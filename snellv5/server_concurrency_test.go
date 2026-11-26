package snellv5_test

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"

	"github.com/sagernet/sing-snell/snellv4"
	"github.com/sagernet/sing-snell/snellv5"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type testHandler struct {
	onConn func(net.Conn)
}

func (h testHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	h.onConn(conn)
	if onClose != nil {
		onClose(nil)
	}
}

func (h testHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if onClose != nil {
		onClose(nil)
	}
}

func TestServerConcurrentFirstWrites(t *testing.T) {
	psk := []byte("test-password")
	client, err := snellv4.NewClient(snellv4.ClientOptions{
		PSK: psk,
	})
	if err != nil {
		t.Fatal(err)
	}

	modes := []string{"write", "write-buffer", "write-vectorised"}
	for _, mode := range modes {
		t.Run(mode, func(t *testing.T) {
			var ln net.Listener
			if mode == "write-vectorised" {
				var err error
				ln, err = net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer ln.Close()
			}
			for range 32 {
				errCh := make(chan error, 1)
				service, err := snellv5.NewService(snellv5.ServiceOptions{
					PSK: psk,
					Handler: testHandler{
						onConn: func(conn net.Conn) {
							defer conn.Close()
							start := make(chan struct{})
							var wg sync.WaitGroup
							errs := make([]error, 2)
							for i := range 2 {
								wg.Add(1)
								go func(idx int) {
									defer wg.Done()
									<-start
									payload := []byte{'A' + byte(idx)}
									switch mode {
									case "write":
										_, errs[idx] = conn.Write(payload)
									case "write-buffer":
										b := buf.NewPacket()
										b.Resize(N.CalculateFrontHeadroom(conn), 0)
										b.Write(payload)
										errs[idx] = conn.(N.ExtendedConn).WriteBuffer(b)
									case "write-vectorised":
										vw, ok := conn.(N.VectorisedWriteCreator).CreateVectorisedWriter()
										if !ok {
											errs[idx] = io.ErrShortWrite
											return
										}
										b := buf.NewPacket()
										b.Resize(N.CalculateFrontHeadroom(conn), 0)
										b.Write(payload)
										errs[idx] = vw.WriteVectorised([]*buf.Buffer{b})
									}
								}(i)
							}
							close(start)
							wg.Wait()
							for _, e := range errs {
								if e != nil {
									errCh <- e
									return
								}
							}
							errCh <- nil
						},
					},
				})
				if err != nil {
					t.Fatal(err)
				}

				var clientRaw, serverRaw net.Conn
				if ln != nil {
					accepted := make(chan net.Conn, 1)
					acceptErr := make(chan error, 1)
					go func() {
						c, aErr := ln.Accept()
						if aErr != nil {
							acceptErr <- aErr
							return
						}
						accepted <- c
					}()
					var dialErr error
					clientRaw, dialErr = net.Dial("tcp", ln.Addr().String())
					if dialErr != nil {
						t.Fatal(dialErr)
					}
					select {
					case serverRaw = <-accepted:
					case aErr := <-acceptErr:
						_ = clientRaw.Close()
						t.Fatal(aErr)
					}
				} else {
					clientRaw, serverRaw = net.Pipe()
				}
				serverDone := make(chan error, 1)
				go func() {
					serverDone <- service.NewConnection(context.Background(), serverRaw, M.Socksaddr{}, nil)
				}()

				proxyConn := client.DialEarlyConn(clientRaw, M.ParseSocksaddr("example.com:443"))
				if _, err := proxyConn.Write([]byte("hi")); err != nil {
					t.Fatal(err)
				}
				got, err := io.ReadAll(proxyConn)
				if err != nil {
					t.Fatal(err)
				}
				if len(got) != 2 || !((got[0] == 'A' && got[1] == 'B') || (got[0] == 'B' && got[1] == 'A')) {
					t.Fatalf("unexpected reply bytes: %q", got)
				}
				if err := <-errCh; err != nil {
					t.Fatal(err)
				}
				_ = proxyConn.Close()
				_ = serverRaw.Close()
				<-serverDone
			}
		})
	}
}
