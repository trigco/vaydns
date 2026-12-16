package smarttransport

import "sync"

// Server is the separate-subdomain-ready endpoint for the prototype.
// It is NOT wired into vaydns-server and must not be deployed to
// production without owner approval and an on-device A/B win.
//
// The DNS layer (dispatcher -> this handler) is intentionally left to
// the integration phase: HandleWire takes one sealed frame payload as
// carried by a query/response and returns sealed frames to send back.
type Server struct {
	mu     sync.Mutex
	codec  *Codec
	sender *Sender
	recv   *Receiver
	// OnStreamData is called with in-order stream payloads. The
	// integration phase connects this to SOCKS/TCP exits per stream.
	OnStreamData func(stream uint8, payload []byte)
}

func NewServer(key []byte, qps float64) (*Server, error) {
	codec, err := NewCodec(key, true)
	if err != nil {
		return nil, err
	}
	recv := NewReceiver()
	return &Server{
		codec:  codec,
		recv:   recv,
		sender: NewSender(codec, NewPacer(qps), DefaultGroupSize, recv),
	}, nil
}

// HandleWire authenticates one inbound frame, delivers in-order data,
// and returns any queued outbound frames (data/parity) that fit the
// pacing budget.
func (s *Server) HandleWire(wire []byte) [][]byte {
	f, err := s.codec.Open(wire)
	if err != nil {
		return nil
	}
	for _, delivered := range s.recv.Accept(f) {
		if s.OnStreamData != nil {
			s.OnStreamData(delivered.StreamID, delivered.Payload)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out [][]byte
	for {
		next := s.sender.Next()
		if next == nil {
			break
		}
		out = append(out, next)
	}
	return out
}

// QueueDownstream queues response data for a stream.
func (s *Server) QueueDownstream(stream uint8, prio Priority, payload []byte) {
	s.sender.Queue(stream, prio, payload)
}
