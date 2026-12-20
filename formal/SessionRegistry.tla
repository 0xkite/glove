------------------------- MODULE SessionRegistry -------------------------
(***************************************************************************)
(* Durable session lifecycle state machine and crash-recovery contract.    *)
(*                                                                         *)
(* Code: src/control/session_registry.cpp,                                 *)
(*       src/control/session_registry_impl.hpp,                            *)
(*       src/control/session_registry_replay.cpp,                          *)
(*       src/control/session_registry_recovery.cpp.                        *)
(*                                                                         *)
(* Models:                                                                 *)
(*   - Linearizable, idempotency-keyed transitions across unmanaged and    *)
(*     managed sessions (created -> preparing -> starting -> running ->    *)
(*     stopping -> exited | failed).                                       *)
(*   - Mandatory terminal receipt reservation before entering starting,    *)
(*     running, or exited states.                                          *)
(*   - Fail-closed poisoning on storage write failure: once poisoned, no   *)
(*     further mutation may succeed.                                       *)
(*   - Crash-recovery candidate completeness: every live session in        *)
(*     {starting, running, stopping} remains discoverable for recovery.    *)
(*                                                                         *)
(* Fault-injection constants (all FALSE in the verified config):           *)
(*   - SkipReceiptCheck: allows starting/exited without receipt binding.   *)
(*   - DropStoppingFromRecovery: omits "stopping" from recovery scans.     *)
(*   - SkipPoisonGuard: allows mutations after a storage failure.          *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Sessions,                  \* bounded set of session IDs
    Keys,                      \* bounded set of idempotency keys
    SkipReceiptCheck,          \* fault: omit terminal receipt check
    DropStoppingFromRecovery,  \* fault: omit stopping sessions from recovery
    SkipPoisonGuard            \* fault: allow mutations after storage poison

ASSUME
    /\ SkipReceiptCheck \in BOOLEAN
    /\ DropStoppingFromRecovery \in BOOLEAN
    /\ SkipPoisonGuard \in BOOLEAN

States == {"absent", "created", "preparing", "starting", "running", "stopping", "exited", "failed"}
LiveStates == {"starting", "running", "stopping"}
Ops == {"none", "create", "reserve", "starting", "running", "stopping", "exited", "failed"}

VARIABLES
    state,          \* [Sessions -> States]
    hasReceipt,     \* [Sessions -> BOOLEAN]: durable terminal receipt reservation bound
    poisoned,       \* BOOLEAN: storage write failed; registry is fail-closed
    keyUsed,        \* [Keys -> BOOLEAN]
    keySession,     \* [Keys -> Sessions]
    keyOp,          \* [Keys -> Ops]
    seq             \* Nat: monotonically increasing durable record count

vars == <<state, hasReceipt, poisoned, keyUsed, keySession, keyOp, seq>>

TypeOK ==
    /\ state \in [Sessions -> States]
    /\ hasReceipt \in [Sessions -> BOOLEAN]
    /\ poisoned \in BOOLEAN
    /\ keyUsed \in [Keys -> BOOLEAN]
    /\ keySession \in [Keys -> Sessions]
    /\ keyOp \in [Keys -> Ops]
    /\ seq \in Nat

Init ==
    /\ state = [s \in Sessions |-> "absent"]
    /\ hasReceipt = [s \in Sessions |-> FALSE]
    /\ poisoned = FALSE
    /\ keyUsed = [k \in Keys |-> FALSE]
    /\ keySession = [k \in Keys |-> CHOOSE s \in Sessions : TRUE]
    /\ keyOp = [k \in Keys |-> "none"]
    /\ seq = 0

CanMutate == (~poisoned) \/ SkipPoisonGuard

Commit(s, k, op, nextState, receiptBound) ==
    /\ CanMutate
    /\ ~keyUsed[k]
    /\ state' = [state EXCEPT ![s] = nextState]
    /\ hasReceipt' = [hasReceipt EXCEPT ![s] = receiptBound]
    /\ keyUsed' = [keyUsed EXCEPT ![k] = TRUE]
    /\ keySession' = [keySession EXCEPT ![k] = s]
    /\ keyOp' = [keyOp EXCEPT ![k] = op]
    /\ seq' = seq + 1
    /\ UNCHANGED poisoned

(* Storage write failure poisons the registry without committing the record. *)
StorageFailure ==
    /\ ~poisoned
    /\ poisoned' = TRUE
    /\ UNCHANGED <<state, hasReceipt, keyUsed, keySession, keyOp, seq>>

(* Idempotent replay of an identical key/session/op is a read-only no-op. *)
IdempotentReplay(s, k, op) ==
    /\ ~poisoned
    /\ keyUsed[k]
    /\ keySession[k] = s
    /\ keyOp[k] = op
    /\ UNCHANGED vars

(* Conflicting reuse of an idempotency key is rejected without mutation. *)
IdempotencyConflict(s, k, op) ==
    /\ ~poisoned
    /\ keyUsed[k]
    /\ (keySession[k] # s \/ keyOp[k] # op)
    /\ UNCHANGED vars

Create(s, k) ==
    /\ state[s] = "absent"
    /\ Commit(s, k, "create", "created", FALSE)

ReserveStart(s, k) ==
    /\ state[s] = "created"
    /\ Commit(s, k, "reserve", "preparing", FALSE)

MarkStarting(s, k, receiptProvided) ==
    /\ state[s] = "preparing"
    /\ (receiptProvided \/ SkipReceiptCheck)
    /\ Commit(s, k, "starting", "starting", receiptProvided)

MarkRunning(s, k) ==
    /\ state[s] = "starting"
    /\ (hasReceipt[s] \/ SkipReceiptCheck)
    /\ Commit(s, k, "running", "running", hasReceipt[s])

MarkStopping(s, k) ==
    /\ state[s] = "running"
    /\ Commit(s, k, "stopping", "stopping", hasReceipt[s])

MarkExited(s, k) ==
    /\ state[s] \in {"running", "stopping"}
    /\ (hasReceipt[s] \/ SkipReceiptCheck)
    /\ Commit(s, k, "exited", "exited", hasReceipt[s])

MarkFailed(s, k) ==
    /\ state[s] \in LiveStates
    /\ Commit(s, k, "failed", "failed", hasReceipt[s])

Next ==
    \/ StorageFailure
    \/ \E s \in Sessions, k \in Keys :
        \/ Create(s, k)
        \/ ReserveStart(s, k)
        \/ MarkStarting(s, k, TRUE)
        \/ MarkStarting(s, k, FALSE)
        \/ MarkRunning(s, k)
        \/ MarkStopping(s, k)
        \/ MarkExited(s, k)
        \/ MarkFailed(s, k)
        \/ \E op \in Ops \ {"none"} :
            \/ IdempotentReplay(s, k, op)
            \/ IdempotencyConflict(s, k, op)

Spec == Init /\ [][Next]_vars

---------------------------------------------------------------------------
RecoveryCandidates ==
    IF DropStoppingFromRecovery
       THEN {s \in Sessions : state[s] \in {"starting", "running"}}
       ELSE {s \in Sessions : state[s] \in LiveStates}

(* Every live session (starting, running, stopping) remains in recovery. *)
RecoveryNeverDropsLive ==
    \A s \in Sessions : (state[s] \in LiveStates) => (s \in RecoveryCandidates)

(* No session reaches starting/running/exited without a receipt reservation. *)
TerminalReceiptRequired ==
    \A s \in Sessions :
        (state[s] \in {"starting", "running", "exited"}) => hasReceipt[s]

(* Record count equals the number of distinct committed idempotency keys. *)
SequenceMatchesCommittedKeys ==
    seq = Cardinality({k \in Keys : keyUsed[k]})

(* Once poisoned, no subsequent state transition commits a new record. *)
PoisonHaltsMutations ==
    [][poisoned => (seq' = seq /\ state' = state)]_vars

===========================================================================
