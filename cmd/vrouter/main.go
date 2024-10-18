package main

import (
	// "bufio"
	"flag"
	"fmt"
	"ip/pkg/ipstack"
	"ip/pkg/lnxconfig"
	// "net/netip"
	"os"
	// "regexp"
)

func main() {
	configFile := flag.String("config", "", "<config file>")
	flag.Parse()
	if *configFile == "" {
		fmt.Fprintf(os.Stderr, "Usage: %s --config <config file>\n", os.Args[0])
		os.Exit(1)
	}

	ipConfig, err := lnxconfig.ParseConfig(*configFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing config file: %v", err)
		os.Exit(1)
	}

	stack, err := ipstack.InitIPStack(ipConfig)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error initializing IP stack: %v", err)
		os.Exit(1)
	}
	stack.RegisterRecvHandler(ipstack.TestProtocolNum, ipstack.TestProtocolHandler)
	stack.RegisterRecvHandler(ipstack.RIPProtocolNum, ipstack.RIPProtocolHandler)

	// regexpSend := regexp.MustCompile(`^send\s+(\d+\.\d+\.\d+\.\d+)\s+(.+)$`)

	// reader := bufio.NewReader(os.Stdin)
	// for {
	// 	fmt.Print("> ")
	// 	input, err := reader.ReadString('\n')
	// 	if err != nil {
	// 		break
	// 	}
	// 	input = input[:len(input)-1] // remove trailing newline

	// 	if match := regexpSend.FindStringSubmatch(input); match != nil {
	// 		dstAddr, err := netip.ParseAddr(match[1])
	// 		if err != nil {
	// 			fmt.Fprintf(os.Stderr, "Error parsing destination address: %v\n", err)
	// 			continue
	// 		}
	// 		err = stack.Send(dstAddr, ipstack.TestProtocolNum, []byte(match[2]))
	// 		if err != nil {
	// 			fmt.Fprintf(os.Stderr, "Error sending message: %v\n", err)
	// 		}
	// 	} else {
	// 		fmt.Fprintf(os.Stderr, "Invalid command: %s\n", input)
	// 	}
	// }
	stack.REPL()
}
