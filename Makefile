EXECS = vhost vrouter

.PHONY: all clean

all: $(EXECS)

$(EXECS): %: cmd/%/main.go pkg/ipstack/protocol.go pkg/lnxconfig/lnxconfig.go
	go build ./cmd/$@

clean:
	rm -rf $(EXECS)