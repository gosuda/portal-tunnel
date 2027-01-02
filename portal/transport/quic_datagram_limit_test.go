package transport

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/gosuda/portal-tunnel/v2/types"
)

func TestDatagramSessionMaximumPayloadAndFlowID(t *testing.T) {
	server, client := newAuthTestConnections(t)
	received := make(chan types.DatagramFrame, 1)
	session := NewDatagramSession(func(_, _ <-chan struct{}, frame types.DatagramFrame) bool {
		received <- frame
		return false
	})
	if _, err := session.Bind(server); err != nil {
		t.Fatal(err)
	}
	defer session.Close("test complete")
	frame := makeMaxPayloadFrame(t, session)
	verifyMaxPayloadOutbound(t, session, client, frame)
	verifyMaxPayloadInbound(t, received, client, frame)
}

func makeMaxPayloadFrame(t *testing.T, session *DatagramSession) types.DatagramFrame {
	t.Helper()
	payload := bytes.Repeat([]byte{0xa5}, types.MaxUDPPayloadSize)
	return types.DatagramFrame{FlowID: ^uint32(0), Payload: payload, LeaseDone: session.leaseDone}
}

func verifyMaxPayloadOutbound(t *testing.T, session *DatagramSession, client *quic.Conn, frame types.DatagramFrame) {
	t.Helper()
	if err := session.SendFrame(frame); err != nil {
		t.Fatalf("send maximum payload: %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	wire, err := client.ReceiveDatagram(ctx)
	if err != nil {
		t.Fatal(err)
	}
	received, err := decodeDatagram(wire)
	if err != nil || received.FlowID != frame.FlowID || !bytes.Equal(received.Payload, frame.Payload) {
		t.Fatalf("maximum payload round trip: %+v, %v", received, err)
	}
}

func verifyMaxPayloadInbound(t *testing.T, inbound <-chan types.DatagramFrame, client *quic.Conn, frame types.DatagramFrame) {
	t.Helper()
	if err := client.SendDatagram(encodeDatagram(frame.FlowID, frame.Payload)); err != nil {
		t.Fatal(err)
	}
	select {
	case received := <-inbound:
		if received.FlowID != frame.FlowID || !bytes.Equal(received.Payload, frame.Payload) {
			t.Fatalf("maximum inbound payload: %+v", received)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for maximum inbound payload")
	}
}
