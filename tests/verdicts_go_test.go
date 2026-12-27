package filtering

import (
	"bufio"
	"os"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// TestParity_DumpVerdicts writes the reference verdict for every name in
// BLOCKHEAD_NAMES to BLOCKHEAD_OUT: B blocked by a list, A allowed by an exception
// rule, - no rule. It runs inside the AdGuard Home source tree through a
// build overlay and uses the three block lists with no rewrites.
func TestParity_DumpVerdicts(t *testing.T) {
	in, out := os.Getenv("BLOCKHEAD_NAMES"), os.Getenv("BLOCKHEAD_OUT")
	if in == "" || out == "" {
		t.Skip("BLOCKHEAD_NAMES and BLOCKHEAD_OUT are not set")
	}

	d, err := New(&Config{Logger: testLogger, DataDir: t.TempDir()}, perfFilters(t))
	require.NoError(t, err)
	t.Cleanup(d.Close)
	setts := &Settings{ProtectionEnabled: true, FilteringEnabled: true}

	f, err := os.Open(in)
	require.NoError(t, err)
	defer f.Close()

	o, err := os.Create(out)
	require.NoError(t, err)
	w := bufio.NewWriterSize(o, 1<<20)

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		name := sc.Text()
		res, cerr := d.CheckHost(name, dns.TypeA, setts)
		require.NoError(t, cerr)

		v := "-"
		switch res.Reason {
		case FilteredBlockList:
			v = "B"
		case NotFilteredAllowList:
			v = "A"
		}
		_, _ = w.WriteString(name + "\t" + v + "\n")
	}
	require.NoError(t, sc.Err())
	require.NoError(t, w.Flush())
	require.NoError(t, o.Close())
}
