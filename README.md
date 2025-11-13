# IP/TCP

An RFC-compliant[^1][^2] implementation of IP/TCP over a virtual UDP link layer, implemented in Go for [CSCI 1680 (Computer Networks)](https://brown-csci1680.github.io/) at Brown University.

[^1]: IP: [RFC 791](https://www.rfc-editor.org/rfc/rfc791)
[^2]: TCP: [RFC 9293](https://datatracker.ietf.org/doc/html/rfc9293)

## Requirements
- `make`
- `golang` v1.22+

## Usage

We provide two executables with command-line interfaces - a router (`vrouter`) and a host (`vhost`) - that demonstrate the functionality of the IP and TCP stack implementation. To build them, simply run `make` in the base directory. Running the executables requires a [`.lnx` configuration file](https://brown-csci1680.github.io/iptcp-docs/specs/lnx-files/), which specifies the network settings for a host or router. These configuration files can be independently created, or also generated from a `.json` file describing the settings of routers and hosts in a certain network. Example `.json` files can be found in [`nets/`](nets/); to convert one to multiple `.lnx` files, run `util/vnet_generate <JSON file> <output dir>`. 

Once you have a `.lnx` configuration file, to run a router or a host run the following command:

```
./[vhost, vrouter] --config <config file>
```

You will now enter the CLI for either the host or router. To see the list of possible commands, type `help` and press Enter.

To simultaneously run an entire network, run `util/vnet_run <dir>`, where `<dir>` is a directory containing `.lnx` configuration files for the network (such as those outputted from running `util/vnet_generate`). This will generate a `tmux` session with separate windows for all routers and hosts in the given network.

The IP/TCP implementations are provided as libraries in [`pkg/`](pkg/), which can be imported and used in other programs. See the source code for `vrouter` and `vhost` in [`cmd/`](cmd/) for examples on how to construct your own IP/TCP stacks and the API that they export.

## IP Design Choices

### Design and data structures

The center of our design is the `IPStack` `struct`, which contains all necessary fields/metadata relating to the IP stack. This includes
 - a routing table that maps IP prefixes (representing a network) to a route through which to send a packet to that network, as stored in a `tableEntry` `struct` that contains
    - the details of the route: either an interface that the destination subnet is located on or a next hop IP
    - the cost of the route
    - when the route was last updated (in the case of learned routes via the RIP protocol)
 - a map from interface names to their metadata as stored in a `interfaceInfo` `struct`, which includes
    - the interface's name
    - the interface's IP address
    - the subnet the interface is connected to
    - the interface's underlying virtual link (i.e. UDP) connection
    - whether or not the interface is enabled
    - a map from IP addresses to virtual link (UDP) addresses of the interface's neighbors on its subnet
 - a map from protocol numbers to the corresponding handler function for that protocol
 - RIP metadata for routers, including neighbors to send RIP updates to, and the time period at which to send updates and for routes to expire
 - any relevant synchronization primitives for the above fields

We also defined `struct`s for RIP messages (`ripMessage` and `ripMessageEntry`), which were serialized and deserialized for use with the RIP protocol.

All users of the IP stack (i.e. the `vhost` and `vrouter`) interact with the IP stack via publicly accessible methods of the `IPStack` `struct`. These methods include `Send()` to send an IP packet to a destination, `RegisterRecvHandler()` for registering a handler for received packets of a certain protocol, as well as methods for modifying interfaces (`EnableInterface()` and `DisableInterface()`) and obtaining information about the IP stack (`PrintInterfaces()`, `PrintNeighbors()`, `PrintRoutes()`). Additionally, our protocol package also provides the public function `InitIPStack` for initializing an `IPStack` `struct`.

### Use of goroutines

For each host, we ran one goroutine for each interface (running `interfaceListen()`), which would continually listen on that interface's virtual link (UDP) connection for any received packets and handle them as appropriate (see below). We additionally also ran one goroutine running `updateNeighbors()`, which would periodically (every 5 seconds) send the contents of the host's RIP table to any nearby specified RIP neighbors, and another goroutine running `removeTimedOutRoutes()`, which would periodically check the last update times of routes in the routing tables, timing them out if they hadn't been updated within the specified duration of 12 seconds.

### Handling IP packets

IP packets were handled by the goroutine for the interface receiving the packet (see above). First, we checked if the interface was disabled, dropping the packet if so. Otherwise, we parsed the IP header, and then verified its checksum and that the TTL was not 0 (dropping the packet if the latter condition did not hold). We then checked if the packet was meant for the current host, checking if the destination IP of the packet matched that of any of the host's interfaces, and if so calling the appropriate packet-receiving handler for the packet's protocol number. Otherwise, we decremented the TTL of the packet, recomputed/restored its checksum, and then consulted the routing table to find the route to send the packet onwards to its destination IP.

## TCP Design Choices

### Key data structure for representing connections

To represent our connections, we used a `Socket` interface that was implemented by both a `TCPListener` struct and a `TCPConn` struct. There were several key components stored in the `TCPConn` struct. 
- metadata for the connection itself (state, the TCP stack, the destination/source IPs/ports)
- information for sending + receiving
    - the send and receive buffers themselves, and metadata for tracking positions (for the send buffer: UNA, NXT, LBW; for the receive buffer: NXT, LBR) in the buffer
        - to implement our circular buffer, we just use a slice with functions adapting pointer math to use the modulo operator to wrap around with in the buffer
    - early arrivals and their location within the buffer
- information for retransmissions
    - the retransmissions are stored in a queue of msgData pointers.
        - msgData is a struct that stores the start/end position of the message in the send buffer, as well as flags for retransmission
        - for retranmitted segments, it also stores the time it was last sent and the number of times it was sentThis is the struct that gets passed in to our sendMsg function regardless of whether or not we are retransmitting.

### Use of goroutines and their interaction with each other and data structures

To start, we have a few goroutine that are established by the host for various commands:
- the accept command creates a goroutine that allows a listener to listen for connections
- the send file command creates a goroutine that handles sending files, repeatedly writing contents of the file in chunks to the connection and then closing the connection
- the receive file command creates a goroutine that handles receiving files, repeatedly reading contents of the file in chunks from the conection and then closing the connection upon EOF

Within the TCP protocol itself, for each connection we create:
- a goroutine running `handleRetranmission()` to handle retransmissions, continually waiting according to RTO before attempting to retransmit any packets at the head of the queue, and restarting its internal timer with a new RTO for any ACKed segment
- a goroutine running `sendData()` that continaully checks for new data to send in the send buffer and then sends it in MSS-sized chunks

Almost every separate logic element (send/receive buffers, retransmission queue, state) has its own mutex, as the several different goroutines all try to modify these same struct elements. We use channels and condition variables to control the interaction between these goroutines, namely for signaling ACKs to update RTO for handling retranmissions; when there is data to send; and when the window size has been updated to exit ZWP.


### Peformance Evaluation and Annotations

We ran both the reference and our implementation (with the reference router) with 0% drop rate. For our implementation, all packets were sent within 0.080 seconds. For the reference implementation, all packets were sent within 0.157 seconds, so our implementation had a x2 speedup.

We also ran our implementation (with the reference router) with a 2% drop rate, with the packet capture saved to `tcpcapture.pcapng`, with the following annotations:
- Packets 1-3 encompass the 3-way handshake, which appear as expected (SYN sent, SYN-ACK sent back, and then ACK sent back).
- Packet 4 shows the first segment sent (of MSS), which was ACKed by the other host as packet 18.
- Packets 170 and 172 display segments that were retransmitted as the original packet was dropped.
- Packet 1588 displays the first FIN+ACK sent as part of the teardown (by the sender host when it finished sending), which was then acknowledged by packet 1593 by the receiver. Packets 1594-1595 display the FIN+ACK sent back by the receiver once it had received all of the prior packets and acknowledged the FIN sent, and then the sender's responding ACK.
