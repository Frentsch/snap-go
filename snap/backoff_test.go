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

package snap

import (
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestRegistrationBackoff(t *testing.T) {
	for attempt := 0; attempt < 30; attempt++ {
		base := min(math.Pow(1.2, float64(attempt)), 20) * float64(time.Second)
		for range 20 {
			d := registrationBackoff(attempt)
			assert.GreaterOrEqual(t, float64(d), base, "attempt %d", attempt)
			assert.LessOrEqual(t, float64(d), base+float64(100*time.Millisecond),
				"attempt %d", attempt)
		}
	}
	assert.InDelta(t, 1.2, registrationBackoff(1).Seconds(), 0.11)
	assert.InDelta(t, 20, registrationBackoff(25).Seconds(), 0.11)
}
