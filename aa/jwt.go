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

package aa

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/scionproto/scion/pkg/private/serrors"
)

var errExpInThePast = errors.New("SNAP token exp claim is in the past")

// expiresAt returns when the JWT token expires, according to its exp claim.
// It does not verify the signature: the client trusts the AA, which it
// reaches over TLS. The result carries a monotonic clock reading, so that a
// change of the wall clock does not move it.
func expiresAt(token string, now time.Time) (time.Time, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return time.Time{}, serrors.New("SNAP token is not a JWT", "parts", len(parts))
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return time.Time{}, serrors.Wrap("decoding SNAP token claims", err)
	}
	var claims struct {
		Exp *json.Number `json:"exp"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return time.Time{}, serrors.Wrap("decoding SNAP token claims", err)
	}
	if claims.Exp == nil {
		return time.Time{}, serrors.New("SNAP token has no exp claim")
	}
	exp, err := strconv.ParseUint(claims.Exp.String(), 10, 63)
	if err != nil {
		return time.Time{}, serrors.Wrap("invalid exp claim in SNAP token", err,
			"exp", claims.Exp.String())
	}
	until := time.Unix(int64(exp), 0).Sub(now)
	if until < 0 {
		return time.Time{}, serrors.JoinNoStack(errExpInThePast, nil, "exp", exp)
	}
	return now.Add(until), nil
}
