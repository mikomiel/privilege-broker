package main

import (
	"bytes"
	"context"
	"errors"
	"log"
	"os/exec"
	"syscall"
	"time"
)

const (
	maxReply    = 1 << 20
	maxLog      = 4 << 10
	callTimeout = 30 * time.Second
	stopDelay   = 2 * time.Second
)

var (
	errBusy   = errors.New("another call still runs")
	errOutput = errors.New("the command wrote too much output")
	errStop   = errors.New("the command did not stop")
)

// command runs one fixed argument list, one process at a time.
type command struct {
	argv    []string
	timeout time.Duration
	slot    chan struct{}
}

func newCommand(argv []string, timeout time.Duration) *command {
	return &command{argv: argv, timeout: timeout, slot: make(chan struct{}, 1)}
}

// capture keeps at most limit bytes. After that it calls full, or drops the
// rest. The buffer is not embedded: its ReadFrom would pass the limit.
type capture struct {
	kept  bytes.Buffer
	limit int
	full  func()
}

func (c *capture) Write(data []byte) (int, error) {
	if room := c.limit - c.kept.Len(); len(data) > room {
		c.kept.Write(data[:room])
		if c.full != nil {
			c.full()
			return room, errOutput
		}
		return len(data), nil
	}
	return c.kept.Write(data)
}

// call sends one frame and returns the output. When started is false, the
// command did not run. After the start, ctx has no effect: a canceled create
// call can already have made a request.
func (c *command) call(ctx context.Context, frame []byte) (output []byte, started bool, err error) {
	wait, stopWaiting := context.WithTimeout(ctx, c.timeout)
	defer stopWaiting()
	select {
	case c.slot <- struct{}{}:
	case <-wait.Done():
		return nil, false, errBusy
	}
	// Until the goroutine below owns the slot, each way out frees it, also a
	// panic: the server recovers it and continues.
	handedOver := false
	defer func() {
		if !handedOver {
			<-c.slot
		}
	}()
	// With a free slot and a canceled call, select can take either case.
	if wait.Err() != nil {
		return nil, false, errBusy
	}

	running, cancel := context.WithTimeout(context.Background(), c.timeout)
	process := exec.CommandContext(running, c.argv[0], c.argv[1:]...)
	stdout, stderr := &capture{limit: maxReply, full: cancel}, &capture{limit: maxLog}
	process.Dir = "/"
	process.Stdin, process.Stdout, process.Stderr = bytes.NewReader(frame), stdout, stderr
	// Its own group: a signal for this server does not stop a create call, and
	// a stop reaches the children of the command too.
	process.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	process.Cancel = func() error { return syscall.Kill(-process.Process.Pid, syscall.SIGKILL) }
	process.WaitDelay = stopDelay
	if err := process.Start(); err != nil {
		cancel()
		return nil, false, err
	}
	done := make(chan error, 1)
	handedOver = true
	go func() {
		err := process.Wait()
		cancel()
		<-c.slot
		done <- err
	}()

	// This account cannot stop a process that sudo started for another account.
	// Then the call returns, and the next call waits until that process ends.
	select {
	case err = <-done:
	case <-time.After(c.timeout + 2*stopDelay):
		return nil, true, errStop
	}
	if stderr.kept.Len() > 0 {
		log.Printf("command: %s", visibleText(stderr.kept.String(), "\n\t"))
	}
	return stdout.kept.Bytes(), true, err
}
