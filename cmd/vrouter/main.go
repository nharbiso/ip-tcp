package main

import (
	"bufio"
	"flag"
	"fmt"
	"ip/pkg/ipstack"
	"ip/pkg/lnxconfig"
	"net/netip"
	"os"
	"strings"
)

type replCmd struct {
	usage string
	desc  string
}

var cmds = []replCmd{
	{"help", "Display all commands"},
	{"exit", "Terminate this program"},
	{"li", "List interfaces"},
	{"lr", "List routes"},
	{"up <ifname>", "Enable an interface"},
	{"down <ifname>", "Disable an interface"},
	{"send <dst IP> <message>", "Send a test packet"},
	{"sf <file> <IP> <port>", "Send a file"},
	{"rf <file> <port>", "Receive a file"},
}

func main() {
	cmdToUsage := make(map[string]string)
	for _, cmdEntry := range cmds {
		cmd := strings.Split(cmdEntry.usage, " ")[0]
		cmdToUsage[cmd] = cmdEntry.usage
	}
	usageStr := getUsageStr()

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

	scanner := bufio.NewReader(os.Stdin)
	for {
		input, err := scanner.ReadString('\n')
		if err != nil {
			break
		}
		input = strings.TrimSpace(input)
		if input == "" {
			continue
		}

		// Handle inputted command
		cmd := strings.Split(input, " ")
		if cmd[0] == "help" {
			if len(cmd) != 1 {
				fmt.Printf("Usage: %s\n", cmdToUsage[cmd[0]])
			} else {
				fmt.Print(usageStr)
			}
		} else if cmd[0] == "exit" {
			if len(cmd) != 1 {
				fmt.Printf("Usage: %s\n", cmdToUsage[cmd[0]])
			} else {
				break
			}
		} else if cmd[0] == "li" {
			if len(cmd) != 1 {
				fmt.Printf("Usage: %s\n", cmdToUsage[cmd[0]])
			} else {
				stack.PrintInterfaces()
			}
		} else if cmd[0] == "ln" {
			if len(cmd) != 1 {
				fmt.Printf("Usage: %s\n", cmdToUsage[cmd[0]])
			} else {
				stack.PrintNeighbors()
			}
		} else if cmd[0] == "lr" {
			if len(cmd) != 1 {
				fmt.Printf("Usage: %s\n", cmdToUsage[cmd[0]])
			} else {
				stack.PrintRoutes()
			}
		} else if cmd[0] == "down" {
			if len(cmd) != 2 {
				fmt.Printf("Usage: %s\n", cmdToUsage[cmd[0]])
			} else {
				err := stack.DisableInterface(cmd[1])
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error: %v\n", err)
				}
			}
		} else if cmd[0] == "up" {
			if len(cmd) != 2 {
				fmt.Printf("Usage: %s\n", cmdToUsage[cmd[0]])
			} else {
				err := stack.EnableInterface(cmd[1])
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error: %v\n", err)
				}
			}
		} else if cmd[0] == "send" {
			if len(cmd) < 2 {
				fmt.Printf("Usage: %s\n", cmdToUsage[cmd[0]])
			} else {
				dstAddr, err := netip.ParseAddr(cmd[1])
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error parsing destination address: %v\n", err)
					continue
				}
				err = stack.Send(dstAddr, ipstack.TestProtocolNum, []byte(strings.Join(cmd[2:], " ")))
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error sending message: %v\n", err)
				}
			}
		} else {
			fmt.Printf("Invalid command: %s\n", input)
			fmt.Printf("Available commands:\n%s", usageStr)
		}
	}
}

func getUsageStr() string {
	maxLen := 0
	for _, cmdEntry := range cmds {
		cmd := strings.Split(cmdEntry.usage, " ")[0]
		if len(cmd) > maxLen {
			maxLen = len(cmd)
		}
	}
	var builder strings.Builder
	for _, cmdEntry := range cmds {
		cmd := strings.Split(cmdEntry.usage, " ")[0]
		builder.WriteString(fmt.Sprintf("%-*s   %s\n", maxLen, cmd, cmdEntry.desc))
	}
	return builder.String()
}
