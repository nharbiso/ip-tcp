## IP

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

## TCP

### Key data structure for representing connections

To represent our connections, we used a `Socket` interface that was implemented by both a `TCPListener` struct and a `TCPConn` struct. There were several key components stored in the `TCPConn` struct. 
- metadata for the connection itself (including state)
- information for sending + receiving
    - the buffers themselves (send and receive), and metadata for tracking position in the buffer
        - to implement our circular buffer, we just use a regular list with functions for pointer math, as well as using the modulo operator to wrap around.
    - early arrivals
- information for retransmissions
    - the retransmissions use a "queue" (quotations because it's just a list that we enqueue and dequeue from) of msgData pointers.
        - msgData is a struct that stores the start/end position of the message in the send buffer, as well as flags for retransmission. This is the struct that gets passed in to our sendMsg function regardless of whether or not we are retransmitting.

### Use of goroutines and their interaction with each other and data structures

To start, we have a few goroutine that are established from the vhost REPL:
- goroutine that allows a listener to listen for connections
- goroutine that handles sending files
- goroutine that handles receiving files

Within the TCP protocol itself, we have:
- goroutine to handle retransmissions
- goroutine to send data

Almost every separate logic element (sending, receiving, retransmissions, state) has its own mutex as the several different goroutines all try to modify these same struct elements. We use some channels and syncConds to control the interaction between these goroutines, namely for signaling ACKs and when sending is (un)blocked. ZWP was also controlled by a channel.

### Reflection

One thing that I think we did well was being adaptable when we realized a design choice we made earlier on in the project wasn't optimal. Early on, we weren't using the 4-tuple to identify connections, but quickly realized that this wouldn't work. We also didn't initially have a state machine, and quite late in the project we refactored to use a msgData struct everywhere instead of only having a struct for retransmissions, which made our code significantly cleaner. Of course if we had known all of these things at the start of the project, it would have made our process simpler as there would have been less refactoring. The last change mentioned (using the msgData) I believe significantly improved our performance, since we were no longer making a copy of data that was already stored inside of the send buffer every time we wanted to send + retransmit a message; we simply just indexed into the buffer whenever possible.


### Bugs

No known ones! :)


### Peformance Evaluation and Annotations

