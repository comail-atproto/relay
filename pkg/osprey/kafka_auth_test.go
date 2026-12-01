// SPDX-License-Identifier: AGPL-3.0-or-later

package osprey

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/segmentio/kafka-go"
	"github.com/segmentio/kafka-go/sasl/plain"
)

func TestEmitterUsesKafkaCredentials(t *testing.T) {
	mechanism := plain.Mechanism{Username: "user", Password: "secret"}
	emitter := NewEmitter("localhost:9092", mechanism)
	defer emitter.Close()
	writer := emitter.writer.(*kafka.Writer)
	transport, ok := writer.Transport.(*kafka.Transport)
	if !ok || transport.SASL != mechanism {
		t.Fatal("producer does not use configured SASL mechanism")
	}
}

// TestAuthenticatedEmitterClosesConnections uses an isolated SASL broker with
// the synthetic relay/test-secret account and automatic topic creation enabled.
func TestAuthenticatedEmitterClosesConnections(t *testing.T) {
	broker := os.Getenv("RELAY_TEST_KAFKA_AUTH_BROKER")
	if broker == "" {
		t.Skip("set RELAY_TEST_KAFKA_AUTH_BROKER for the isolated SASL broker")
	}
	mechanism := plain.Mechanism{Username: "relay", Password: "test-secret"}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	dialer := &kafka.Dialer{Timeout: 10 * time.Second, SASLMechanism: mechanism}
	conn, err := dialer.DialContext(ctx, "tcp", broker)
	if err != nil {
		t.Fatal(err)
	}
	err = conn.CreateTopics(kafka.TopicConfig{Topic: defaultTopic, NumPartitions: 1, ReplicationFactor: 1})
	conn.Close()
	if err != nil && !errors.Is(err, kafka.TopicAlreadyExists) {
		t.Fatal(err)
	}
	emitter := NewEmitter(broker, mechanism)
	writer := emitter.writer.(*kafka.Writer)
	transport := writer.Transport.(*kafka.Transport)
	completed := make(chan error, 1)
	completion := writer.Completion
	writer.Completion = func(messages []kafka.Message, err error) {
		completion(messages, err)
		completed <- err
	}
	var opened, closed atomic.Int32
	transport.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
		if err != nil {
			return nil, err
		}
		opened.Add(1)
		return &countedKafkaConn{Conn: conn, closed: &closed}, nil
	}
	emitter.Emit(ctx, EventData{EventType: EventRelayAttempt, SenderDID: "did:example:cleanup"})
	if err := emitter.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-completed:
		if err != nil {
			t.Fatalf("write fixture event: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("emitter did not complete the fixture event")
	}
	if opened.Load() == 0 {
		t.Fatal("emitter did not connect to the broker")
	}
	deadline := time.Now().Add(5 * time.Second)
	for closed.Load() != opened.Load() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if closed.Load() != opened.Load() {
		t.Fatalf("broker connections left open: opened=%d closed=%d", opened.Load(), closed.Load())
	}
}

type countedKafkaConn struct {
	net.Conn
	closed *atomic.Int32
	once   sync.Once
}

func (c *countedKafkaConn) Close() error {
	c.once.Do(func() { c.closed.Add(1) })
	return c.Conn.Close()
}
