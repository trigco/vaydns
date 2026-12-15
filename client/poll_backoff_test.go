package client

import (
	"testing"
	"time"
)

func TestPollDelayAfterSendIdleVsActive(t *testing.T) {
	if got := pollDelayAfterSend(2*time.Second, false); got != initPollDelay {
		t.Fatalf("active send must reset to fast poll, got %v", got)
	}
	if got := pollDelayAfterSend(initPollDelay, true); got != idlePollDelay {
		t.Fatalf("idle keepalive send must keep idle floor, got %v", got)
	}
	if got := pollDelayAfterSend(4*time.Second, true); got != 4*time.Second {
		t.Fatalf("idle send must not shrink backed-off delay, got %v", got)
	}
}

func TestShouldSkipIdlePoll(t *testing.T) {
	now := time.Now()
	// Keepalive pong 50ms after the ping, no bulk traffic for a minute.
	if !shouldSkipIdlePoll(now, now.Add(-50*time.Millisecond), now.Add(-time.Minute)) {
		t.Fatal("idle pong poll should be skipped")
	}
	// Bulk traffic 1s ago: fast path, never skip.
	if shouldSkipIdlePoll(now, now.Add(-50*time.Millisecond), now.Add(-time.Second)) {
		t.Fatal("active poll must not be skipped")
	}
	// Idle but nothing sent recently: timer-equivalent poll allowed.
	if shouldSkipIdlePoll(now, now.Add(-2*time.Second), now.Add(-time.Minute)) {
		t.Fatal("idle poll after quiet period should be allowed")
	}
}

// Simulate the idle sendLoop schedule: keepalive data every 5s, timer
// polls doubling. Before the fix the keepalive reset pollDelay to
// 25ms, giving ~5 timer polls + pong poll per second; now the delay
// never drops below idlePollDelay while idle.
func TestIdlePollScheduleBounded(t *testing.T) {
	delay := initPollDelay
	polls := 0
	// 60s of idle: each second, a keepalive send arms
	// pollDelayAfterSend; timer polls fire every `delay`.
	for sec := 0; sec < 60; sec++ {
		delay = pollDelayAfterSend(delay, true)
		elapsed := time.Duration(0)
		for elapsed+delay <= time.Second {
			elapsed += delay
			polls++
			delay *= 2
			if delay > maxPollDelay {
				delay = maxPollDelay
			}
		}
	}
	if polls > 90 { // <=1.5 polls/s average idle, vs ~360 before
		t.Fatalf("idle polls in 60s = %d, want <= 90", polls)
	}
}
