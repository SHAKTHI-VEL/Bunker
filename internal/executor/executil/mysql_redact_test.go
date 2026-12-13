package executil

import (
	"errors"
	"strings"
	"testing"
)

func TestMySQLErrorsCarryNoData(t *testing.T) {
	t.Parallel()

	for _, stderr := range []string{
		"--------------\ninsert into t values ('alice@secret.example')\n--------------\n\nERROR 1062 (23000) at line 1: Duplicate entry 'alice@secret.example' for key 'PRIMARY'",
		"ERROR 1064 (42000) at line 2: You have an error in your SQL syntax near 'bogus 'alice@secret.example'\nsecond' at line 1",
		"ERROR 1366 (22007): Incorrect integer value: 'alice@secret.example' for column 'x'",
		`ERROR 1: E11000 duplicate key error collection: shop.users index: email_1 dup key: { email: "alice@secret.example" }`,
		"ERROR 1: E11000 duplicate key error dup key: { note: \"x\nalice@secret.example\" }]",
	} {
		got := WithStderr(errors.New("failed"), stderr, nil).Error()
		if strings.Contains(got, "alice") || !strings.Contains(got, "ERROR 1") {
			t.Errorf("%q", got)
		}
	}
}
