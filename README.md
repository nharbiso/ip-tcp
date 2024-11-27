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



### Use of goroutines and their interaction with each other and data structures



### Reflection



### Bugs

No known ones! :)


### Peformance Evaluation and Annotations

