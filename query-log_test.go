package rdns

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestQueryLog(t *testing.T) {
	ecs := testResponseQuery()
	ecs.SetEdns0(4096, false)
	ecs.IsEdns0().Option = []dns.EDNS0{ecsOption(1, "198.51.100.0", 24)}
	ci := ClientInfo{SourceIP: net.IP{192, 0, 2, 1}}

	tests := map[LogFormat]string{
		"": `source-ip=192.0.2.1 question-name=example.com. question-class=IN question-type=A
source-ip=192.0.2.1 question-name=example.com. question-class=IN question-type=A ecs-addr=198.51.100.0`,
		LogFormatText: `source-ip=192.0.2.1 question-name=example.com. question-class=IN question-type=A
source-ip=192.0.2.1 question-name=example.com. question-class=IN question-type=A ecs-addr=198.51.100.0`,
		LogFormatJSON: `"source-ip":"192.0.2.1","question-name":"example.com.","question-class":"IN","question-type":"A"}
"source-ip":"192.0.2.1","question-name":"example.com.","question-class":"IN","question-type":"A","ecs-addr":"198.51.100.0"}`,
	}
	for format, expected := range tests {
		t.Run(string(format), func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "query.log")
			for _, q := range []*dns.Msg{testResponseQuery(), ecs} { // Added to what's in the file
				upstream := new(TestResolver)
				r, err := NewQueryLogResolver("test-query-log", upstream, QueryLogResolverOptions{OutputFile: file, OutputFormat: format})
				require.NoError(t, err)
				_, err = r.Resolve(q, ci)
				require.NoError(t, err)
				require.Equal(t, 1, upstream.HitCount())
			}
			info, err := os.Stat(file)
			require.NoError(t, err)
			require.Equal(t, os.FileMode(0600), info.Mode())
			b, err := os.ReadFile(file)
			require.NoError(t, err)

			// Lines start with the time
			var lines []string
			for line := range strings.Lines(string(b)) {
				timestamp, rest := "", ""
				if format == LogFormatJSON {
					var entry struct{ Time string }
					require.NoError(t, json.Unmarshal([]byte(line), &entry))
					timestamp = entry.Time
					_, rest, _ = strings.Cut(line, ",")
				} else {
					timestamp, rest, _ = strings.Cut(strings.TrimPrefix(line, "time="), " ")
				}
				_, err := time.Parse(time.RFC3339Nano, timestamp)
				require.NoError(t, err)
				lines = append(lines, strings.TrimSpace(rest))
			}
			require.Equal(t, expected, strings.Join(lines, "\n"))
		})
	}

	_, err := NewQueryLogResolver("test-query-log", new(TestResolver), QueryLogResolverOptions{OutputFormat: "xml"})
	require.Error(t, err)
	_, err = NewQueryLogResolver("test-query-log", new(TestResolver), QueryLogResolverOptions{OutputFile: t.TempDir()})
	require.Error(t, err)
}
