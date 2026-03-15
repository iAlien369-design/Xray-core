package conf

import (
	"net"
	"strconv"
	"strings"

	"github.com/golang/protobuf/proto"
	v2net "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/proxy/freedom"
)

// FragmentConfig holds the JSON configuration for the fragment feature.
// Fragment splits outgoing TCP data into smaller chunks to bypass DPI censorship.
//
// Example JSON configuration:
//
//	{
//	  "protocol": "freedom",
//	  "settings": {
//	    "fragment": {
//	      "packets": "tlshello",
//	      "length": "100-200",
//	      "interval": "10-20"
//	    }
//	  }
//	}
//
// packets: "tlshello" fragments only the TLS ClientHello handshake packet.
//
//	A range like "1-3" fragments TCP packets 1 through 3.
//	An empty string or omitted value fragments all TCP packets.
//
// length: range of fragment sizes in bytes, e.g. "100-200".
// interval: range of delays in milliseconds between fragments, e.g. "10-20".
//
//	Use "0-0" for no delay.
//
// maxSplit: optional maximum number of fragments for TLS Hello mode, e.g. "2-3".
type FragmentConfig struct {
	Packets  string `json:"packets"`
	Length   string `json:"length"`
	Interval string `json:"interval"`
	MaxSplit string `json:"maxSplit"`
}

// parseFragmentRange parses a range string like "100-200" into min and max uint64 values.
func parseFragmentRange(s string) (uint64, uint64, error) {
	s = strings.TrimSpace(s)
	parts := strings.SplitN(s, "-", 2)
	if len(parts) != 2 {
		return 0, 0, newError("invalid range: ", s)
	}
	minVal, err := strconv.ParseUint(strings.TrimSpace(parts[0]), 10, 64)
	if err != nil {
		return 0, 0, newError("invalid range min: ", parts[0]).Base(err)
	}
	maxVal, err := strconv.ParseUint(strings.TrimSpace(parts[1]), 10, 64)
	if err != nil {
		return 0, 0, newError("invalid range max: ", parts[1]).Base(err)
	}
	return minVal, maxVal, nil
}

type FreedomConfig struct {
	DomainStrategy string          `json:"domainStrategy"`
	Timeout        *uint32         `json:"timeout"`
	Redirect       string          `json:"redirect"`
	UserLevel      uint32          `json:"userLevel"`
	Fragment       *FragmentConfig `json:"fragment"`
}

// Build implements Buildable
func (c *FreedomConfig) Build() (proto.Message, error) {
	config := new(freedom.Config)
	config.DomainStrategy = freedom.Config_AS_IS
	switch strings.ToLower(c.DomainStrategy) {
	case "useip", "use_ip", "use-ip":
		config.DomainStrategy = freedom.Config_USE_IP
	case "useip4", "useipv4", "use_ip4", "use_ipv4", "use_ip_v4", "use-ip4", "use-ipv4", "use-ip-v4":
		config.DomainStrategy = freedom.Config_USE_IP4
	case "useip6", "useipv6", "use_ip6", "use_ipv6", "use_ip_v6", "use-ip6", "use-ipv6", "use-ip-v6":
		config.DomainStrategy = freedom.Config_USE_IP6
	}

	if c.Timeout != nil {
		config.Timeout = *c.Timeout
	}
	config.UserLevel = c.UserLevel
	if len(c.Redirect) > 0 {
		host, portStr, err := net.SplitHostPort(c.Redirect)
		if err != nil {
			return nil, newError("invalid redirect address: ", c.Redirect, ": ", err).Base(err)
		}
		port, err := v2net.PortFromString(portStr)
		if err != nil {
			return nil, newError("invalid redirect port: ", c.Redirect, ": ", err).Base(err)
		}
		config.DestinationOverride = &freedom.DestinationOverride{
			Server: &protocol.ServerEndpoint{
				Port: uint32(port),
			},
		}

		if len(host) > 0 {
			config.DestinationOverride.Server.Address = v2net.NewIPOrDomain(v2net.ParseAddress(host))
		}
	}

	if c.Fragment != nil {
		fragment := new(freedom.Fragment)

		switch strings.ToLower(c.Fragment.Packets) {
		case "tlshello":
			// TLS Hello Fragmentation: fragment only the first TLS ClientHello packet
			fragment.PacketsFrom = 0
			fragment.PacketsTo = 1
		case "":
			// TCP Segmentation: fragment all TCP packets
			fragment.PacketsFrom = 0
			fragment.PacketsTo = 0
		default:
			// TCP Segmentation with packet range, e.g. "1-3"
			from, to, err := parseFragmentRange(c.Fragment.Packets)
			if err != nil {
				return nil, newError("invalid fragment packets range").Base(err)
			}
			fragment.PacketsFrom = from
			fragment.PacketsTo = to
			if fragment.PacketsFrom == 0 {
				return nil, newError("fragment PacketsFrom cannot be 0 for a numeric range. Use \"tlshello\" for TLS Hello fragmentation.")
			}
		}

		if c.Fragment.Length == "" {
			return nil, newError("fragment length cannot be empty")
		}
		lengthMin, lengthMax, err := parseFragmentRange(c.Fragment.Length)
		if err != nil {
			return nil, newError("invalid fragment length range").Base(err)
		}
		if lengthMin == 0 {
			return nil, newError("fragment LengthMin cannot be 0")
		}
		fragment.LengthMin = lengthMin
		fragment.LengthMax = lengthMax

		if c.Fragment.Interval == "" {
			return nil, newError("fragment interval cannot be empty")
		}
		intervalMin, intervalMax, err := parseFragmentRange(c.Fragment.Interval)
		if err != nil {
			return nil, newError("invalid fragment interval range").Base(err)
		}
		fragment.IntervalMin = intervalMin
		fragment.IntervalMax = intervalMax

		if c.Fragment.MaxSplit != "" {
			maxSplitMin, maxSplitMax, err := parseFragmentRange(c.Fragment.MaxSplit)
			if err != nil {
				return nil, newError("invalid fragment maxSplit range").Base(err)
			}
			fragment.MaxSplitMin = maxSplitMin
			fragment.MaxSplitMax = maxSplitMax
		}

		config.Fragment = fragment
	}

	return config, nil
}
