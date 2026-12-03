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

// ringBits is the size of the bitmap of received counters. The window is
// one word smaller than the bitmap, because the bitmap is cleared word by
// word, as in WireGuard.
const (
	ringBits         = 8192
	ringWords        = ringBits / 64
	replayWindowSize = ringBits - 64
)

// rejectAfterMessages is the counter at which a session must not be used any
// more, as in WireGuard.
const rejectAfterMessages = (1 << 64) - (1 << 13) - 1

// replayWindow rejects counters that were already received or that are too
// old. It is not safe for concurrent use.
type replayWindow struct {
	// next is the highest counter received so far, plus one; zero means that
	// nothing was received.
	next uint64
	bits [ringWords]uint64
}

// check returns whether the counter is acceptable, without recording it.
func (w *replayWindow) check(counter uint64) bool {
	if counter >= rejectAfterMessages {
		return false
	}
	if counter >= w.next {
		return true
	}
	if w.next-counter > replayWindowSize {
		return false
	}
	return w.bits[(counter/64)%ringWords]&(1<<(counter%64)) == 0
}

// accept records the counter if it is acceptable and returns whether it was.
// Call it only for authenticated packets.
func (w *replayWindow) accept(counter uint64) bool {
	if !w.check(counter) {
		return false
	}
	if counter >= w.next {
		if w.next == 0 {
			w.bits = [ringWords]uint64{}
		} else {
			oldWord := (w.next - 1) / 64
			newWord := counter / 64
			if newWord-oldWord >= ringWords {
				w.bits = [ringWords]uint64{}
			} else {
				for i := oldWord + 1; i <= newWord; i++ {
					w.bits[i%ringWords] = 0
				}
			}
		}
		w.next = counter + 1
	}
	w.bits[(counter/64)%ringWords] |= 1 << (counter % 64)
	return true
}
