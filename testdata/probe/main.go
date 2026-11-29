// Command probe is built statically by the end-to-end tests: it makes raw
// system calls that an injected library can never see.
package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

func main() {
	switch os.Args[1] {
	case "tcp":
		c, err := net.DialTimeout("tcp", os.Args[2], 20*time.Second)
		if err != nil {
			fmt.Println("ERR", err)
			return
		}
		body, _ := io.ReadAll(c)
		fmt.Println("GOT", string(body))
	case "udp":
		c, err := net.Dial("udp", os.Args[2])
		if err != nil {
			fmt.Println("ERR", err)
			return
		}
		_, err = c.Write([]byte("leak"))
		fmt.Println("SENT", err)
	case "udpsendto":
		c, err := net.ListenPacket("udp4", ":0")
		if err != nil {
			fmt.Println("ERR", err)
			return
		}
		addr, _ := net.ResolveUDPAddr("udp4", os.Args[2])
		_, err = c.WriteTo([]byte("leak"), addr)
		fmt.Println("SENT", err)
	case "serve":
		l, err := net.Listen("tcp", os.Args[2])
		if err != nil {
			fmt.Println("ERR", err)
			return
		}
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_, _ = io.WriteString(c, "served")
			c.Close()
		}
	case "resolve":
		addrs, err := net.LookupHost(os.Args[2])
		fmt.Println("ADDR", addrs, err)
	}
}
