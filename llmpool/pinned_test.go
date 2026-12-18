package llmpool

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// pinnedErr is how a provider marks a failure that must stay on its profile.
type pinnedErr struct{ error }

func (pinnedErr) PinnedToProfile() bool { return true }
func (e pinnedErr) Unwrap() error       { return e.error }

// A pinned failure is never handed to the next member and leaves the breaker
// alone, whatever its status says (a used-up subscription reads as 402, a
// local bridge fault has no status at all), streaming and atomic alike.
func TestPinnedFailureStaysOnItsProfile(t *testing.T) {
	for _, cause := range []error{
		fmt.Errorf("claude-oauth: status 402: Claude subscription usage limit reached (quota exhausted)"),
		errors.New("claude-oauth: desync: the model started a turn the host did not ask for"),
		fmt.Errorf("claude-oauth: status 529: overloaded"),
	} {
		pinned := pinnedErr{cause}
		if !Pinned(pinned) || !Pinned(fmt.Errorf("wrapped: %w", pinned)) || Pinned(cause) || Pinned(nil) {
			t.Fatalf("Pinned misreads %v", cause)
		}
		a := &fakeProv{name: "a", errs: []error{pinned}}
		b := okProv("b", "paid")
		reg := NewRegistry(nil, nil)
		p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, reg)
		if _, err := drain(p.Stream(context.Background(), llm.CompletionRequest{})); !errors.Is(err, cause) || errors.Is(err, ErrExhausted) {
			t.Fatalf("stream err %v", err)
		}
		if _, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{}); !errors.Is(err, cause) {
			t.Fatalf("complete err %v", err)
		}
		if b.calls != 0 {
			t.Fatalf("%v: the next member was called %d times", cause, b.calls)
		}
		if st := reg.Get(1); st.Fails != 0 || st.Trips != 0 || st.Open() {
			t.Fatalf("%v: breaker moved: %+v", cause, st)
		}
		// The task router's own health reporting is neutral too.
		if tripped, _ := reg.RecordCall(context.Background(), 1, false, false, pinned); tripped || reg.Get(1).Fails != 0 {
			t.Fatalf("RecordCall tripped on a pinned failure")
		}
	}
}
