// Copyright 2026 ETH Zurich
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package snaptun

import "sync"

const (
	// MaxPacket is the largest SCION packet that a tunnel carries, whatever
	// the link MTU. It is more than snet and the routers handle (9188
	// bytes).
	MaxPacket = maxMessage - dataOverhead
	// maxMessage is the largest message that tunnels and servers receive.
	// The Go allocator has a size class for it.
	maxMessage = 9472
	// dataOverhead is what a data message adds to a SCION packet.
	dataOverhead = dataHeaderLen + aeadTagLen
)

// messageBuf holds one message. messageBufs recycles them, so that packets
// do not allocate.
type messageBuf [maxMessage]byte

var messageBufs = sync.Pool{New: func() any { return new(messageBuf) }}
