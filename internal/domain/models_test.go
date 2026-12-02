package domain

import "testing"

func TestRunTerminalStatesCannotRevive(t *testing.T) {
	for _, state := range []RunState{RunSucceeded, RunFailed, RunCanceled} {
		for _, next := range []RunState{RunPending, RunRunning, RunWaitingApproval, RunSucceeded, RunFailed, RunCanceled} {
			if CanTransition(state, next) {
				t.Fatalf("terminal %s revived as %s", state, next)
			}
		}
	}
	if CanTransition(RunPending, RunSucceeded) {
		t.Fatal("pending run cannot jump to success")
	}
	if !CanTransition(RunWaitingApproval, RunRunning) {
		t.Fatal("approved run must resume")
	}
}
