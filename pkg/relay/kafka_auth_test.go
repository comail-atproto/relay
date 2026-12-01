// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"bytes"
	"context"
	"os"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/osprey"

	"github.com/segmentio/kafka-go"
	"github.com/segmentio/kafka-go/sasl/plain"
)

func TestConsumerUsesKafkaCredentials(t *testing.T) {
	mechanism := plain.Mechanism{Username: "user", Password: "secret"}
	consumer := NewOspreyEventConsumer("localhost:9092", nil, WithConsumerSASL(mechanism))
	defer consumer.Close()
	reader := consumer.reader.(*kafka.Reader)
	if reader.Config().Dialer.SASLMechanism != mechanism {
		t.Fatal("consumer does not use configured SASL mechanism")
	}
	if consumer.kafkaDialer.SASLMechanism != mechanism {
		t.Fatal("metadata check does not use configured SASL mechanism")
	}
}

// TestKafkaSASLIntegration requires an isolated broker with the synthetic
// relay/test-secret SASL/PLAIN account and automatic topic creation enabled.
func TestKafkaSASLIntegration(t *testing.T) {
	broker := os.Getenv("RELAY_TEST_KAFKA_AUTH_BROKER")
	if broker == "" {
		t.Skip("set RELAY_TEST_KAFKA_AUTH_BROKER for the isolated SASL broker")
	}
	mechanism := plain.Mechanism{Username: "relay", Password: "test-secret"}
	dialer := &kafka.Dialer{Timeout: 10 * time.Second, SASLMechanism: mechanism}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	conn, err := dialer.DialContext(ctx, "tcp", broker)
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	err = conn.CreateTopics(kafka.TopicConfig{Topic: OspreyOutputTopic, NumPartitions: 1, ReplicationFactor: 1}, kafka.TopicConfig{Topic: "osprey.actions_input", NumPartitions: 1, ReplicationFactor: 1})
	conn.Close()
	if err != nil {
		t.Fatalf("create fixture topics: %v", err)
	}
	consumer := NewOspreyEventConsumer(broker, nil, WithConsumerSASL(mechanism))
	defer consumer.Close()
	if err := consumer.topologyCheck(ctx); err != nil {
		t.Fatalf("authenticated metadata: %v", err)
	}
	transport := &kafka.Transport{SASL: mechanism}
	defer transport.CloseIdleConnections()
	writer := &kafka.Writer{Addr: kafka.TCP(broker), Topic: OspreyOutputTopic, Transport: transport}
	defer writer.Close()
	if err := writer.WriteMessages(ctx, kafka.Message{Value: []byte("synthetic result")}); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	message, err := consumer.reader.FetchMessage(ctx)
	if err != nil || string(message.Value) != "synthetic result" {
		t.Fatalf("authenticated result read: %q, %v", message.Value, err)
	}
	input := kafka.NewReader(kafka.ReaderConfig{Brokers: []string{broker}, Topic: "osprey.actions_input", Dialer: dialer, StartOffset: kafka.FirstOffset})
	defer input.Close()
	emitter := osprey.NewEmitter(broker, mechanism)
	emitter.Emit(ctx, osprey.EventData{EventType: osprey.EventRelayAttempt, SenderDID: "did:example:synthetic"})
	if err := emitter.Close(); err != nil {
		t.Fatalf("flush emitter: %v", err)
	}
	message, err = input.ReadMessage(ctx)
	if err != nil || !bytes.Contains(message.Value, []byte("did:example:synthetic")) {
		t.Fatalf("authenticated event write: %v", err)
	}
	bad := NewOspreyEventConsumer(broker, nil, WithConsumerSASL(plain.Mechanism{Username: "relay", Password: "wrong"}))
	defer bad.Close()
	if err := bad.topologyCheck(ctx); err == nil {
		t.Fatal("metadata accepted wrong password")
	}
}
