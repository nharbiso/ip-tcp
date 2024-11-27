package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"ip/pkg/ipstack"
	"ip/pkg/lnxconfig"
	"ip/pkg/tcpstack"
	"net/netip"
	"os"
	"strconv"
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
	{"ls", "List sockets"},
	{"a <port>", "Listen on a port and accept new connections"},
	{"c <ip> <port>", "Connect to a TCP socket"},
	{"s <socket ID> <data>", "Send on a socket"},
	{"r <socket ID> <num bytes>", "Receive on a socket"},
	{"sf <filename> <ip> <port>", "Send a file"},
	{"rf <filename> <port>", "Receive a file"},
	{"cl <socket ID>", "Close a socket"},
}

var sockets map[uint]tcpstack.Socket

const chunkSize = 1000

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

	ipStack, err := ipstack.InitIPStack(ipConfig)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error initializing IP stack: %v", err)
		os.Exit(1)
	}
	ipStack.RegisterRecvHandler(ipstack.TestProtocolNum, ipstack.TestProtocolHandler)

	tcpStack, err := tcpstack.InitTCPStack(ipStack, ipConfig)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error initializing TCP stack: %v", err)
		os.Exit(1)
	}

	sockets = make(map[uint]tcpstack.Socket)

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
				ipStack.PrintInterfaces()
			}
		} else if cmd[0] == "ln" {
			if len(cmd) != 1 {
				fmt.Printf("Usage: %s\n", cmdToUsage[cmd[0]])
			} else {
				ipStack.PrintNeighbors()
			}
		} else if cmd[0] == "lr" {
			if len(cmd) != 1 {
				fmt.Printf("Usage: %s\n", cmdToUsage[cmd[0]])
			} else {
				ipStack.PrintRoutes()
			}
		} else if cmd[0] == "down" {
			if len(cmd) != 2 {
				fmt.Printf("Usage: %s\n", cmdToUsage[cmd[0]])
			} else {
				err := ipStack.DisableInterface(cmd[1])
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error: %v\n", err)
				}
			}
		} else if cmd[0] == "up" {
			if len(cmd) != 2 {
				fmt.Printf("Usage: %s\n", cmdToUsage[cmd[0]])
			} else {
				err := ipStack.EnableInterface(cmd[1])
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
				err = ipStack.Send(dstAddr, ipstack.TestProtocolNum, []byte(strings.Join(cmd[2:], " ")))
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error sending message: %v\n", err)
				}
			}
		} else if cmd[0] == "ls" {
			if len(cmd) != 1 {
				fmt.Printf("Usage: %s\n", cmdToUsage[cmd[0]])
			} else {
				tcpStack.PrintSockets()
			}
		} else if cmd[0] == "a" {
			if len(cmd) != 2 {
				fmt.Printf("Usage: %s\n", cmdToUsage[cmd[0]])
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
					sockets[listener.ID] = listener
					fmt.Printf("Created listen socket with ID %d\n", listener.ID)
					go func() {
						for {
							conn, err := listener.Accept()
							if err != nil {
								fmt.Fprintf(
									os.Stderr,
									"Error accepting connections from socket %d: %v\n",
									listener.ID, err,
								)
								return
							}
							sockets[conn.ID] = conn
							fmt.Printf(
								"New connection on socket %d => created new socket %d\n",
								listener.ID, conn.ID,
							)
						}
					}()
				}
			}
		} else if cmd[0] == "c" {
			if len(cmd) != 3 {
				fmt.Printf("Usage: %s\n", cmdToUsage[cmd[0]])
			} else {
				ip, err := netip.ParseAddr(cmd[1])
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error parsing IP: %v\n", err)
					continue
				}
				port, err := strconv.ParseUint(cmd[2], 10, 16)
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error parsing port number: %v\n", err)
					continue
				}
				conn, err := tcpStack.Connect(ip, uint16(port))
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error creating TCP connection: %v\n", err)
					continue
				}
				sockets[conn.ID] = conn
				fmt.Printf("Created new socket with ID %d\n", conn.ID)
			}
		} else if cmd[0] == "s" {
			if len(cmd) < 3 {
				fmt.Printf("Usage: %s\n", cmdToUsage[cmd[0]])
			} else {
				id, err := strconv.ParseUint(cmd[1], 10, 32)
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error parsing socket ID: %v\n", err)
					continue
				}
				socket, ok := sockets[uint(id)]
				if !ok {
					fmt.Fprintf(os.Stderr, "Error: invalid socket ID\n")
					continue
				}
				conn, ok := socket.(*tcpstack.TCPConn)
				if !ok {
					fmt.Fprintf(os.Stderr, "Error: socket is not a TCPConn\n")
					continue
				}
				num, err := conn.Write([]byte(strings.Join(cmd[2:], " ")))
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error sending data: %v\n", err)
					continue
				}
				fmt.Printf("Sent %d bytes\n", num)
			}
		} else if cmd[0] == "r" {
			if len(cmd) != 3 {
				fmt.Printf("Usage: %s\n", cmdToUsage[cmd[0]])
			} else {
				id, err := strconv.ParseUint(cmd[1], 10, 32)
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error parsing socket ID: %v\n", err)
					continue
				}
				socket, ok := sockets[uint(id)]
				if !ok {
					fmt.Fprintf(os.Stderr, "Error: invalid socket ID\n")
					continue
				}
				conn, ok := socket.(*tcpstack.TCPConn)
				if !ok {
					fmt.Fprintf(os.Stderr, "Error: socket is not a TCPConn\n")
					continue
				}
				num, err := strconv.ParseUint(cmd[2], 10, 32)
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error parsing number of bytes: %v\n", err)
					continue
				}
				buf := make([]byte, num)
				bytesRead, err := conn.Read(buf)
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error reading data: %v\n", err)
					continue
				}
				fmt.Printf("Received %d bytes: %s\n", bytesRead, string(buf[:bytesRead]))
			}
		} else if cmd[0] == "cl" {
			if len(cmd) != 2 {
				fmt.Printf("Usage: %s\n", cmdToUsage[cmd[0]])
			} else {
				id, err := strconv.ParseUint(cmd[1], 10, 32)
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error parsing socket ID: %v\n", err)
					continue
				}
				conn, ok := sockets[uint(id)]
				if !ok {
					fmt.Fprintf(os.Stderr, "Invalid socket ID\n")
					continue
				}
				err = conn.Close()
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error closing socket: %v\n", err)
				}
			}
		} else if cmd[0] == "sf" {
			if len(cmd) != 4 {
				fmt.Printf("Usage: %s\n", cmdToUsage[cmd[0]])
			} else {
				file := cmd[1]
				dstIP, err := netip.ParseAddr(cmd[2])
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error parsing IP address: %v\n", err)
					continue
				}
				port, err := strconv.ParseUint(cmd[3], 10, 16)
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error parsing port: %v\n", err)
					continue
				}
				go SendFile(tcpStack, file, dstIP, uint16(port))
			}
		} else if cmd[0] == "rf" {
			if len(cmd) != 3 {
				fmt.Printf("Usage: %s\n", cmdToUsage[cmd[0]])
			} else {
				file := cmd[1]
				port, err := strconv.ParseUint(cmd[2], 10, 16)
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error parsing port: %v\n", err)
					continue
				}
				go RecvFile(tcpStack, file, uint16(port))
			}
		} else {
			fmt.Printf("Invalid command: %s\n", input)
			fmt.Printf("Available commands:\n%s", usageStr)
		}
	}
}

// Established a connection with the given IP and port, and sends the contents
// of the given file over the connection
func SendFile(tcpStack *tcpstack.TCPStack, filepath string, dstIP netip.Addr, port uint16) {
	// Check for file existing and read contents
	fileContents, err := os.ReadFile(filepath)
	if err != nil {
		fmt.Printf("Error reading file: %v\n", err)
		return
	}

	// Establish connection
	conn, err := tcpStack.Connect(dstIP, port)
	if err != nil {
		fmt.Printf("Error establishing connection: %v\n", err)
		return
	}

	bytesSent := 0
	for i := 0; i < len(fileContents); i += chunkSize {
		end := min(i + chunkSize, len(fileContents))
		nSent, err := conn.Write(fileContents[i:end])
		if err != nil {
			fmt.Printf("Error writing to connection: %v\n", err)
			err = conn.Close()
			if err != nil {
				fmt.Printf("Error closing connection: %v\n", err)
			}
			return
		}
		bytesSent += nSent
	}
	err = conn.Close()
	if err != nil {
		fmt.Printf("Error closing connection: %v\n", err)
	}
	fmt.Printf("Sent %d bytes\n", bytesSent)
}

// Listens a connection on the given port to read the the contents of a file,
// to be outputted at the given file path
func RecvFile(tcpStack *tcpstack.TCPStack, filepath string, port uint16) {
	// Establish listener
	listener, err := tcpStack.Listen(port)
	if err != nil {
		fmt.Printf("Error listening on port %d: %v\n", port, err)
		return
	}
	defer func() {
		err = listener.Close()
		if err != nil {
			fmt.Printf("Error closing listener: %v\n", err)
		}
	}()

	// Accept connection
	conn, err := listener.Accept()
	if err != nil {
		fmt.Printf("Error accepting connection: %v\n", err)
		return
	}
	defer func() {
		err = conn.Close()
		if err != nil {
			fmt.Printf("Error closing connection: %v\n", err)
		}
	}()

	// Open file
	file, err := os.Create(filepath)
	if err != nil {
		fmt.Printf("Error opening file: %v\n", err)
		return
	}
	defer file.Close()

	bytesReceived := 0
	for { // Loop reading file contents until done or error
		buf := make([]byte, chunkSize)
		nRead, readErr := conn.Read(buf)
		if readErr != nil && readErr != io.EOF {
			fmt.Printf("Error reading from connection: %v\n", err)
			break
		}
		_, err := file.Write(buf[:nRead])
		if err != nil {
			fmt.Printf("Error writing to file: %v\n", err)
		}
		bytesReceived += nRead
		if readErr == io.EOF {
			break
		}
	}
	fmt.Printf("Received %d bytes\n", bytesReceived)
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
