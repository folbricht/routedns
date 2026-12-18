package rdns

import (
	"expvar"
	"fmt"
	"strings"

	syslog "github.com/RackSec/srslog"
	"github.com/miekg/dns"
)

// Syslog forwards every query unmodified and logs the content to syslog
type Syslog struct {
	id       string
	resolver Resolver
	opt      SyslogOptions
	lines    chan string // Waiting to be sent
	dropped  *expvar.Int // Lines that weren't sent
}

const (
	// Further lines are dropped, so that queries don't wait for the server.
	syslogQueueSize = 1000

	// Longer lines are cut off.
	maxSyslogLine = 8192

	// Only the first records of a response are logged.
	maxSyslogRecords = 100
)

var _ Resolver = &Syslog{}

type SyslogOptions struct {
	// "udp", "tcp", "unix". Defaults to "udp"
	Network string

	// Remote address, defaults to local syslog server
	Address string

	// Priority value as per https://pkg.go.dev/log/syslog#Priority
	Priority int

	// Syslog tag
	Tag string

	// Log requests and/or responses
	LogRequest  bool
	LogResponse bool

	// Log all response records, including those that do not match the query type
	Verbose bool
}

// NewSyslog returns a new instance of a Syslog generator.
func NewSyslog(id string, resolver Resolver, opt SyslogOptions) *Syslog {
	r := &Syslog{
		id:       id,
		resolver: resolver,
		opt:      opt,
		lines:    make(chan string, syslogQueueSize),
		dropped:  getVarInt("syslog", id, "dropped"),
	}
	go r.send()
	return r
}

// send the queued lines to the server.
func (r *Syslog) send() {
	writer, err := syslog.Dial(r.opt.Network, r.opt.Address, syslog.Priority(r.opt.Priority), r.opt.Tag)
	if err != nil {
		Log.Error("failed to initialize syslog", "id", r.id, "error", err)
	}
	for line := range r.lines {
		if writer == nil { // Not connected, only count the lines
			r.dropped.Add(1)
			continue
		}
		if _, err := writer.Write([]byte(line)); err != nil {
			r.dropped.Add(1)
			Log.Warn("failed to send syslog", "id", r.id, "error", err)
		}
	}
}

// log queues a line without waiting.
func (r *Syslog) log(line string) {
	if len(line) > maxSyslogLine {
		line = strings.Clone(line[:maxSyslogLine]) // Don't keep the rest in memory
	}
	select {
	case r.lines <- line:
	default:
		r.dropped.Add(1)
	}
}

// Resolve passes a DNS query through unmodified. Query details are sent via syslog.
func (r *Syslog) Resolve(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
	if r.opt.LogRequest {
		msg := fmt.Sprintf("id=%s qid=%d type=query client=%s qtype=%s qname=%s", r.id, q.Id, ci.SourceIP.String(), qType(q), qName(q))
		r.log(msg)
	}

	a, err := r.resolver.Resolve(q, ci)
	if err == nil && a != nil && r.opt.LogResponse {
		if a.Rcode == dns.RcodeSuccess {
			var answerRRs = a.Answer
			// Only print the records that match the query type if verbose=false
			if !r.opt.Verbose {
				answerRRs = make([]dns.RR, 0, len(a.Answer))
				for _, rr := range a.Answer {
					if rr.Header().Rrtype != q.Question[0].Qtype {
						continue
					}
					answerRRs = append(answerRRs, rr)
				}
			}

			for i, rr := range answerRRs[:min(len(answerRRs), maxSyslogRecords)] {
				s := strings.ReplaceAll(rr.String(), "\t", " ")
				msg := fmt.Sprintf("id=%s qid=%d type=answer answer-num=%d/%d qtype=%s qname=%s answer=%q", r.id, q.Id, i+1, len(answerRRs), qType(q), qName(q), s)
				r.log(msg)
			}
			// Synthesize a NODATA rcode when the response is NOERROR without any response records
			if len(answerRRs) == 0 {
				msg := fmt.Sprintf("id=%s qid=%d type=answer qtype=%s qname=%s rcode=NODATA", r.id, q.Id, qType(q), qName(q))
				r.log(msg)
			}
		} else {
			msg := fmt.Sprintf("id=%s qid=%d type=answer qtype=%s qname=%s rcode=%s", r.id, q.Id, qType(q), qName(q), dns.RcodeToString[a.Rcode])
			r.log(msg)
		}
	}
	return a, err
}

func (r *Syslog) String() string {
	return r.id
}
