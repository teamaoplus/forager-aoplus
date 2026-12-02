package discovery

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"nudgebee/forager/pkg/proxy/ssh/hostkeys"
)

// Target status values. These are the forager's view of what happened; the
// server maps them onto asset coverage states and gap reasons.
const (
	StatusOK            = "ok"
	StatusSSHRefused    = "ssh-refused"
	StatusSSHAuthFailed = "ssh-auth-failed"
	StatusTimeout       = "timeout"
	StatusError         = "error"
)

// TargetResult is the per-host outcome of an inventory run. Collector output
// is returned raw: parsing lives server-side so that fixing a parser never
// requires touching the agent.
type TargetResult struct {
	Host                      string             `json:"host"`
	Status                    string             `json:"status"`
	Error                     string             `json:"error,omitempty"`
	Facts                     map[string]string  `json:"facts,omitempty"`
	Collected                 map[string]string  `json:"collectors,omitempty"`
	CollectorExitCodes        map[string]int     `json:"collector_exit_codes,omitempty"`
	CollectorTruncated        map[string]bool    `json:"collector_truncated,omitempty"`
	CollectorOutputLimitBytes int                `json:"collector_output_limit_bytes,omitempty"`
	Failed                    map[string]string  `json:"collector_errors,omitempty"`
	Skipped                   []SkippedCollector `json:"skipped_collectors,omitempty"`
	DurationS                 float64            `json:"duration_seconds"`
}

// execConfig is the tunable part of an inventory run.
type execConfig struct {
	port             int
	concurrency      int
	hostTimeout      time.Duration
	commandTimeout   time.Duration
	maxOutputBytes   int
	dialTimeout      time.Duration
	sshClientConfig  *ssh.ClientConfig
	collectorPurpose string

	// hostKeyAlgos picks the host key algorithms to request per address from
	// known_hosts; nil leaves x/crypto's defaults. See hostkeys.
	hostKeyAlgos func(addr string) []string
}

// runInventory collects from every target concurrently, bounded by
// cfg.concurrency. One target's failure never fails the batch: an unreachable
// host is a coverage gap to report, not an error to abort on.
func runInventory(ctx context.Context, targets []string, pack *Pack, cfg execConfig) []TargetResult {
	results := make([]TargetResult, len(targets))
	sem := make(chan struct{}, cfg.concurrency)
	var wg sync.WaitGroup

	for i, host := range targets {
		wg.Add(1)
		go func(idx int, h string) {
			defer wg.Done()

			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				results[idx] = TargetResult{Host: h, Status: StatusTimeout, Error: "batch cancelled before start"}
				return
			}

			hostCtx, cancel := context.WithTimeout(ctx, cfg.hostTimeout)
			defer cancel()
			results[idx] = inventoryHost(hostCtx, h, pack, cfg)
		}(i, host)
	}

	wg.Wait()
	return results
}

func inventoryHost(ctx context.Context, host string, pack *Pack, cfg execConfig) TargetResult {
	start := time.Now()
	res := TargetResult{Host: host}
	defer func() { res.DurationS = time.Since(start).Seconds() }()

	client, err := dial(ctx, host, cfg)
	if err != nil {
		res.Status = classifyDialError(err)
		res.Error = err.Error()
		return res
	}
	defer func() { _ = client.Close() }()

	// Probe facts first: the pack's guards are evaluated against them.
	probeOut, _, _, _, err := runCommand(ctx, client, factsProbe, cfg)
	if err != nil {
		res.Status = StatusError
		res.Error = fmt.Sprintf("facts probe: %v", err)
		return res
	}
	res.Facts = parseFacts(probeOut)

	collectors, skipped := pack.SelectPurpose(res.Facts, cfg.collectorPurpose)
	res.Skipped = skipped
	res.Collected = make(map[string]string, len(collectors))
	res.CollectorExitCodes = make(map[string]int, len(collectors))
	res.CollectorTruncated = make(map[string]bool, len(collectors))
	res.CollectorOutputLimitBytes = cfg.maxOutputBytes

	for _, c := range collectors {
		if ctx.Err() != nil {
			res.Status = StatusTimeout
			res.Error = "host timeout during collection"
			return res
		}
		out, stderr, exitCode, truncated, err := runCommand(ctx, client, c.Cmd, cfg)
		if err != nil {
			if res.Failed == nil {
				res.Failed = make(map[string]string, 1)
			}
			res.Failed[c.ID] = err.Error()
			continue
		}
		res.CollectorExitCodes[c.ID] = exitCode
		res.CollectorTruncated[c.ID] = truncated
		// A non-zero exit is not an error here: `dnf needs-restarting -r`
		// signals its answer through the exit code, and stderr is useful
		// context for the server-side parser either way.
		if stderr != "" {
			out = out + "\n[stderr]\n" + stderr
		}
		res.Collected[c.ID] = out
	}

	res.Status = StatusOK
	return res
}

func dial(ctx context.Context, host string, cfg execConfig) (*ssh.Client, error) {
	addr := net.JoinHostPort(host, strconv.Itoa(cfg.port))

	d := net.Dialer{Timeout: cfg.dialTimeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}

	// Bound the handshake too: a TCP-reachable host that never completes the
	// SSH handshake would otherwise hold a slot for the whole host timeout.
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	c, chans, reqs, err := ssh.NewClientConn(conn, addr, hostkeys.ClientConfig(cfg.sshClientConfig, cfg.hostKeyAlgos, addr))
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})

	return ssh.NewClient(c, chans, reqs), nil
}

// classifyDialError maps a connection failure onto a status the server can
// turn into a gap reason. "Why can't we see this host" is the product
// question Phase 0 answers, so the distinction matters.
func classifyDialError(err error) string {
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "unable to authenticate"),
		strings.Contains(msg, "no supported methods remain"),
		strings.Contains(msg, "permission denied"):
		return StatusSSHAuthFailed
	case strings.Contains(msg, "connection refused"),
		strings.Contains(msg, "no route to host"),
		strings.Contains(msg, "network is unreachable"),
		strings.Contains(msg, "connection reset"):
		return StatusSSHRefused
	case strings.Contains(msg, "timeout"), strings.Contains(msg, "deadline exceeded"),
		strings.Contains(msg, "i/o timeout"):
		return StatusTimeout
	default:
		return StatusError
	}
}

// runCommand executes one command and returns stdout and stderr, each capped
// at cfg.maxOutputBytes. It also returns the command's exit code and whether
// either stream exceeded the cap. A package list on a large host is big but
// bounded; an unbounded read here would let one host exhaust the forager's
// memory.
func runCommand(ctx context.Context, client *ssh.Client, cmd string, cfg execConfig) (string, string, int, bool, error) {
	if cfg.maxOutputBytes < 0 {
		cfg.maxOutputBytes = 0
	}
	cmdCtx, cancel := context.WithTimeout(ctx, cfg.commandTimeout)
	defer cancel()

	session, err := client.NewSession()
	if err != nil {
		return "", "", 0, false, fmt.Errorf("new session: %w", err)
	}
	defer func() { _ = session.Close() }()

	stdoutPipe, err := session.StdoutPipe()
	if err != nil {
		return "", "", 0, false, fmt.Errorf("stdout pipe: %w", err)
	}
	stderrPipe, err := session.StderrPipe()
	if err != nil {
		return "", "", 0, false, fmt.Errorf("stderr pipe: %w", err)
	}

	// Commands come from a content pack read off local disk and verified
	// against the configured Ed25519 key before reaching this point. A
	// request selects a pack by version and cannot supply one, so no part of
	// an action's payload is executed here.
	if err := session.Start(cmd); err != nil {
		return "", "", 0, false, fmt.Errorf("start: %w", err)
	}

	// stdout and stderr must be drained concurrently. Reading them in
	// sequence deadlocks whenever the remote fills one pipe's buffer while we
	// are still blocked on the other — `dnf repolist` writing warnings to
	// stderr ahead of its stdout is enough to trigger it.
	type readResult struct {
		stdout, stderr []byte
		truncated      bool
	}
	var readResultTruncated atomic.Bool
	readCh := make(chan readResult, 1)
	go func() {
		var out, errOut []byte
		var readWG sync.WaitGroup
		readWG.Add(2)
		go func() {
			defer readWG.Done()
			out, _ = io.ReadAll(io.LimitReader(stdoutPipe, int64(cfg.maxOutputBytes)+1))
			if len(out) > cfg.maxOutputBytes {
				out = out[:cfg.maxOutputBytes]
				readResultTruncated.Store(true)
			}
			// Discard the remainder so a host exceeding the cap cannot block
			// on a full pipe and hold the session open until timeout.
			_, _ = io.Copy(io.Discard, stdoutPipe)
		}()
		go func() {
			defer readWG.Done()
			errOut, _ = io.ReadAll(io.LimitReader(stderrPipe, int64(cfg.maxOutputBytes)+1))
			if len(errOut) > cfg.maxOutputBytes {
				errOut = errOut[:cfg.maxOutputBytes]
				readResultTruncated.Store(true)
			}
			_, _ = io.Copy(io.Discard, stderrPipe)
		}()
		readWG.Wait()
		readCh <- readResult{out, errOut, readResultTruncated.Load()}
	}()

	waitCh := make(chan error, 1)
	go func() { waitCh <- session.Wait() }()

	var read readResult
	select {
	case read = <-readCh:
	case <-cmdCtx.Done():
		_ = session.Signal(ssh.SIGKILL)
		return "", "", 0, false, fmt.Errorf("command timed out")
	}

	exitCode := 0
	select {
	case waitErr := <-waitCh:
		// Non-zero exit is reported through output, not as a Go error:
		// `dnf needs-restarting -r` answers through its exit code.
		if waitErr != nil {
			var exitErr *ssh.ExitError
			if !errors.As(waitErr, &exitErr) {
				return "", "", 0, read.truncated, fmt.Errorf("wait: %w", waitErr)
			}
			exitCode = exitErr.ExitStatus()
		}
	case <-cmdCtx.Done():
		_ = session.Signal(ssh.SIGKILL)
		return "", "", 0, read.truncated, fmt.Errorf("command timed out")
	}

	return string(read.stdout), string(read.stderr), exitCode, read.truncated, nil
}
