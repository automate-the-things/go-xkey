package audit

import (
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// keyUseRingCapacity bounds the key-use events one xkms service keeps in
// memory; the oldest event is dropped when the ring is full.
const keyUseRingCapacity = 1024

// NewKeyUseSink returns the audit sink an in-process xkms service writes its
// key-use decisions to (KeyUseAudit). go-xkms refuses every key use of a
// service without one. The sink is a bounded in-process ring buffer: it ends
// with the process and nothing is written to disk. It is for a process with no
// audit store; one that has a store uses QRDBStore.KeyUseSink.
func NewKeyUseSink() xkms.QRDBNodeAuditLogger {
	return xkms.NewQRDBAuditRingBuffer(keyUseRingCapacity)
}
