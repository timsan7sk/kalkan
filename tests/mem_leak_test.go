package tests

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func TestMemLeak(t *testing.T) {
	requireIntegration(t)
	if testing.Short() || os.Getenv("KALKAN_STRESS_TESTS") != "1" {
		t.Skip("set KALKAN_STRESS_TESTS=1 and omit -short to run memory leak test")
	}

	raw := make([]byte, 262144)
	if _, err := rand.Read(raw); err != nil {
		t.Fatalf("rand error: %v", err)
	}
	payload := base64.StdEncoding.EncodeToString(raw)

	const iterations = 200
	const warmup = 20

	var rssAfterWarmup uint64
	for i := 0; i < iterations; i++ {
		if _, err := mod.SignData("", payload, "", defaultCMSSignFlags); err != nil {
			t.Fatalf("sign error at iter %d: %v", i, err)
		}
		if i == warmup {
			runtime.GC()
			rssAfterWarmup = readVmRSSBytes(t)
		}
	}

	runtime.GC()
	rssFinal := readVmRSSBytes(t)
	t.Log(memStatString(iterations, rssFinal))

	if rssAfterWarmup > 0 && rssFinal > rssAfterWarmup {
		growthMB := float64(rssFinal-rssAfterWarmup) / (1024 * 1024)
		if growthMB > 64 {
			t.Fatalf("excessive RSS growth: +%.2fMB (warmup=%.2fMB, final=%.2fMB)",
				growthMB,
				float64(rssAfterWarmup)/(1024*1024),
				float64(rssFinal)/(1024*1024),
			)
		}
	}
}

func memStatString(iter int, rss uint64) string {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)

	return fmt.Sprintf("iter=%d alloc=%.2fMB rss=%.2fMB",
		iter,
		float64(m.Alloc)/1024.0/1024.0,
		float64(rss)/1024.0/1024.0,
	)
}

func readVmRSSBytes(t *testing.T) uint64 {
	t.Helper()

	f, err := os.Open("/proc/self/status")
	if err != nil {
		return 0
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "VmRSS:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				kb, err := strconv.ParseUint(fields[1], 10, 64)
				if err == nil {
					return kb * 1024
				}
			}
		}
	}
	if err := sc.Err(); err != nil {
		t.Logf("read /proc/self/status scanner error: %v", err)
	}
	return 0
}
