package localapi

import (
	"bytes"
	"strings"
	"sync"
	"time"
)

const defaultLogCapacity = 400

// LogEntry represents a structured daemon log record exposed over /local/v1/logs and /local/v1/watch.
type LogEntry struct {
	Time    time.Time `json:"time"`
	Level   string    `json:"level"`
	Source  string    `json:"source"`
	Message string    `json:"message"`
}

// LogBuffer is a thread-safe ring buffer and live pub-sub broadcaster for daemon logs.
// It implements io.Writer so standard Go log output can tee directly into LocalAPI subscribers.
type LogBuffer struct {
	mu          sync.Mutex
	capacity    int
	entries     []LogEntry
	partial     bytes.Buffer
	nextSubID   uint64
	subscribers map[uint64]chan LogEntry
}

// NewLogBuffer creates a bounded log ring buffer with live subscriber fan-out.
func NewLogBuffer(capacity int) *LogBuffer {
	if capacity <= 0 {
		capacity = defaultLogCapacity
	}
	return &LogBuffer{
		capacity:    capacity,
		entries:     make([]LogEntry, 0, capacity),
		subscribers: make(map[uint64]chan LogEntry),
	}
}

// Write implements io.Writer, splitting incoming byte streams on newline boundaries.
func (b *LogBuffer) Write(p []byte) (int, error) {
	total := len(p)
	b.mu.Lock()
	b.partial.Write(p)
	var lines []string
	for {
		data := b.partial.Bytes()
		idx := bytes.IndexByte(data, '\n')
		if idx < 0 {
			break
		}
		line := string(bytes.TrimRight(data[:idx], "\r"))
		b.partial.Next(idx + 1)
		if strings.TrimSpace(line) != "" {
			lines = append(lines, line)
		}
	}
	var subs []chan LogEntry
	var emitted []LogEntry
	for _, raw := range lines {
		entry := classifyLogLine(raw)
		b.appendLocked(entry)
		emitted = append(emitted, entry)
	}
	if len(emitted) > 0 && len(b.subscribers) > 0 {
		subs = make([]chan LogEntry, 0, len(b.subscribers))
		for _, ch := range b.subscribers {
			subs = append(subs, ch)
		}
	}
	b.mu.Unlock()

	for _, entry := range emitted {
		for _, ch := range subs {
			select {
			case ch <- entry:
			default:
			}
		}
	}
	return total, nil
}

// Add appends an explicit structured log record and broadcasts it to active watchers.
func (b *LogBuffer) Add(level, source, message string) {
	msg := strings.TrimSpace(message)
	if msg == "" {
		return
	}
	lvl := strings.ToUpper(strings.TrimSpace(level))
	if lvl == "" {
		lvl = "INFO"
	}
	src := strings.TrimSpace(source)
	if src == "" {
		src = "daemon"
	}
	entry := LogEntry{
		Time:    time.Now().UTC(),
		Level:   lvl,
		Source:  src,
		Message: msg,
	}

	b.mu.Lock()
	b.appendLocked(entry)
	subs := make([]chan LogEntry, 0, len(b.subscribers))
	for _, ch := range b.subscribers {
		subs = append(subs, ch)
	}
	b.mu.Unlock()

	for _, ch := range subs {
		select {
		case ch <- entry:
		default:
		}
	}
}

func (b *LogBuffer) appendLocked(entry LogEntry) {
	if len(b.entries) >= b.capacity {
		copy(b.entries, b.entries[1:])
		b.entries[len(b.entries)-1] = entry
		return
	}
	b.entries = append(b.entries, entry)
}

// Snapshot returns a copy of buffered log entries in chronological order.
func (b *LogBuffer) Snapshot() []LogEntry {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]LogEntry, len(b.entries))
	copy(out, b.entries)
	return out
}

// Subscribe registers a non-blocking live log listener and returns an unsubscribe closure.
func (b *LogBuffer) Subscribe() (<-chan LogEntry, func()) {
	ch := make(chan LogEntry, 64)
	if b == nil {
		close(ch)
		return ch, func() {}
	}
	b.mu.Lock()
	b.nextSubID++
	id := b.nextSubID
	b.subscribers[id] = ch
	b.mu.Unlock()

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			b.mu.Lock()
			delete(b.subscribers, id)
			close(ch)
			b.mu.Unlock()
		})
	}
	return ch, unsub
}

func classifyLogLine(raw string) LogEntry {
	trimmed := strings.TrimSpace(raw)
	// Strip standard Go log timestamp prefix ("2006/01/02 15:04:05 ") when present.
	if len(trimmed) > 20 && trimmed[4] == '/' && trimmed[7] == '/' && trimmed[10] == ' ' && trimmed[13] == ':' && trimmed[16] == ':' {
		trimmed = strings.TrimSpace(trimmed[20:])
	}
	source := "daemon"
	if strings.HasPrefix(trimmed, "[") {
		if end := strings.IndexByte(trimmed, ']'); end > 1 && end < 24 {
			source = strings.TrimSpace(trimmed[1:end])
			trimmed = strings.TrimSpace(trimmed[end+1:])
		}
	}
	lower := strings.ToLower(trimmed)
	level := "INFO"
	switch {
	case strings.Contains(lower, "error") || strings.Contains(lower, "failed") || strings.Contains(lower, "fatal"):
		level = "ERROR"
	case strings.Contains(lower, "warn") || strings.Contains(lower, "retrying") || strings.Contains(lower, "timeout"):
		level = "WARN"
	}
	return LogEntry{
		Time:    time.Now().UTC(),
		Level:   level,
		Source:  source,
		Message: trimmed,
	}
}
