package main

import (
	"bufio"
	"flag"
	"fmt"
	"ip/pkg/ipstack"
	"ip/pkg/lnxconfig"
	"ip/pkg/tcpstack"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

const usageStr = "exit\t\t\tTerminate this program\n" +
	"li\t\t\tList interfaces\n" +
	"lr\t\t\tList routes\n" +
	"up <ifname>\t\tEnable an interface\n" +
	"down <ifname>\t\tDisable an interface\n" +
	"send <dst IP> <message>\tSend test packet\n" +
	"a <port>\t\tCreate a TCP listener\n" +
	"c <vip> <port>\t\tCreate a TCP connection\n" +
	"ls\t\t\tList sockets\n"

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

	tcpStack, err := tcpstack.InitTCPStack(stack)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error initializing TCP stack: %v", err)
		os.Exit(1)
	}

	scanner := bufio.NewReader(os.Stdin)
	for {
		input, err := scanner.ReadString('\n')
		if err != nil {
			break
		}
		input = input[:len(input)-1] // remove trailing newline

		// Handle inputted command
		cmd := strings.Split(input, " ")
		if cmd[0] == "help" {
			if len(cmd) != 1 {
				fmt.Println("Usage: help")
			} else {
				fmt.Print(usageStr)
			}
		} else if cmd[0] == "exit" {
			if len(cmd) != 1 {
				fmt.Println("Usage: exit")
			} else {
				break
			}
		} else if cmd[0] == "li" {
			if len(cmd) != 1 {
				fmt.Println("Usage: li")
			} else {
				stack.PrintInterfaces()
			}
		} else if cmd[0] == "ln" {
			if len(cmd) != 1 {
				fmt.Println("Usage: ln")
			} else {
				stack.PrintNeighbors()
			}
		} else if cmd[0] == "lr" {
			if len(cmd) != 1 {
				fmt.Println("Usage: lr")
			} else {
				stack.PrintRoutes()
			}
		} else if cmd[0] == "down" {
			if len(cmd) != 2 {
				fmt.Println("Usage: down <ifname>")
			} else {
				err := stack.DisableInterface(cmd[1])
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error: %v\n", err)
				}
			}
		} else if cmd[0] == "up" {
			if len(cmd) != 2 {
				fmt.Println("Usage: up <ifname>")
			} else {
				err := stack.EnableInterface(cmd[1])
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error: %v\n", err)
				}
			}
		} else if cmd[0] == "send" {
			if len(cmd) < 2 {
				fmt.Println("Usage: send <dst IP> <message>")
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
		} else if cmd[0] == "a" {
			if len(cmd) != 2 {
				fmt.Println("Usage: a <port>")
			} else {
				port, err := strconv.ParseUint(cmd[1], 10, 16)
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error parsing port number: %v\n", err)
					continue
				}
				listener, err := tcpStack.Listen(uint16(port))
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error creating TCP listener: %v\n", err)
				} else {
					go func() {
						for {
							_, err := listener.Accept()
							if err != nil {
								fmt.Fprintf(os.Stderr, "Error accepting connection: %v\n", err)
								break
							}
						}
					}()
				}
			}
		} else if cmd[0] == "c" {
			if len(cmd) != 3 {
				fmt.Println("Usage: c <vip> <port>")
			} else {
				vip, err := netip.ParseAddr(cmd[1])
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error parsing VIP: %v\n", err)
					continue
				}
				port, err := strconv.ParseUint(cmd[2], 10, 16)
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error parsing port number: %v\n", err)
					continue
				}
				_, err = tcpStack.Connect(vip, uint16(port))
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error creating TCP connection: %v\n", err)
					break
				}
			}
		} else if cmd[0] == "ls" {
			if len(cmd) != 1 {
				fmt.Println("Usage: ls")
			} else {
				fmt.Printf("SID\tLAddr\tLPort\tRAddr\tRPort\tStatus\n")
				tcpStack.PrintSockets()
			}
		} else { // TODO: s (send on socket), r (receive on socket), cl (close a socket), sf (send file), rf (receive file)
			fmt.Printf("Invalid command: %s\n", input)
			fmt.Printf("Available commands:\n%s", usageStr)
		}
	}
}
