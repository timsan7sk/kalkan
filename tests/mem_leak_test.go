package tests

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"pki.gov.kz/go/kalkan"
)

func TestMemLeak(t *testing.T) {
	requireIntegration(t)
	if testing.Short() || !cfg.Stress {
		t.Skip("pass -stress flag (without -short) or set stress:true in config to run memory leak test")
	}

	t.Run("CMS SignData+VerifyData", func(t *testing.T) {
		raw := make([]byte, 128*1024)
		if _, err := rand.Read(raw); err != nil {
			t.Fatalf("rand error: %v", err)
		}
		payload := base64.StdEncoding.EncodeToString(raw)

		runRSSLeakCheck(t, 200, 20, 64, func(i int) error {
			sig, err := mod.SignData("", payload, "", defaultCMSSignFlags)
			if err != nil {
				return fmt.Errorf("sign iter %d: %w", i, err)
			}
			if _, err := mod.VerifyData(sig, "", "", kalkan.FlagSignCMS|kalkan.FlagInBase64); err != nil {
				return fmt.Errorf("verify iter %d: %w", i, err)
			}
			return nil
		})
	})

	t.Run("XML SignXML+VerifyXML+XMLFinalize", func(t *testing.T) {
		xmlDoc := "<document><body id=\"b1\">" + strings.Repeat("kalkan-xml-stress-", 256) + "</body></document>"

		runRSSLeakCheck(t, 150, 20, 64, func(i int) error {
			signed, err := mod.SignXML(xmlDoc, "", 0, "", "", "")
			if err != nil {
				return fmt.Errorf("sign xml iter %d: %w", i, err)
			}
			if _, err := mod.VerifyXML("", signed, 0); err != nil {
				return fmt.Errorf("verify xml iter %d: %w", i, err)
			}
			if i > 0 && i%50 == 0 {
				mod.XMLFinalize()
			}
			return nil
		})
		mod.XMLFinalize()
	})
}

func runRSSLeakCheck(t *testing.T, iterations, warmup int, maxGrowthMB float64, fn func(i int) error) {
	t.Helper()

	var rssAfterWarmup uint64
	for i := 0; i < iterations; i++ {
		if err := fn(i); err != nil {
			t.Fatal(err)
		}
		if i == warmup {
			runtime.GC()
			rssAfterWarmup = readVmRSSBytes(t)
		}
	}

	runtime.GC()
	rssFinal := readVmRSSBytes(t)
	t.Log(memStatString(iterations, rssFinal))

	if rssAfterWarmup == 0 || rssFinal == 0 {
		t.Log("RSS measurement unavailable on this platform; skipping RSS threshold assertion")
		return
	}

	if rssFinal > rssAfterWarmup {
		growthMB := float64(rssFinal-rssAfterWarmup) / (1024 * 1024)
		if growthMB > maxGrowthMB {
			t.Fatalf("excessive RSS growth: +%.2fMB (warmup=%.2fMB, final=%.2fMB, limit=%.2fMB)",
				growthMB,
				float64(rssAfterWarmup)/(1024*1024),
				float64(rssFinal)/(1024*1024),
				maxGrowthMB,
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

// readVmRSSBytes returns current process RSS in bytes on Linux (/proc/self/status)
// and FreeBSD (ps -o rss=), falling back to getrusage maxrss (KiB on both OSes).
func readVmRSSBytes(t *testing.T) uint64 {
	t.Helper()

	if runtime.GOOS == "linux" {
		if rss := readLinuxProcRSS(t); rss > 0 {
			return rss
		}
	}

	if rss := readPSRSS(t); rss > 0 {
		return rss
	}

	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err == nil && ru.Maxrss > 0 {
		return uint64(ru.Maxrss) * 1024
	}
	return 0
}

func readLinuxProcRSS(t *testing.T) uint64 {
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

func readPSRSS(t *testing.T) uint64 {
	t.Helper()

	out, err := exec.Command("ps", "-o", "rss=", "-p", strconv.Itoa(os.Getpid())).Output()
	if err != nil {
		return 0
	}
	kb, err := strconv.ParseUint(strings.TrimSpace(string(out)), 10, 64)
	if err != nil {
		return 0
	}
	return kb * 1024
}
