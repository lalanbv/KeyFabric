----------------------------- MODULE KeyFabricI0 -----------------------------
EXTENDS Naturals, FiniteSets

VARIABLES scenario, write, send, read
vars == <<scenario, write, send, read>>

Slots == {1, 2}
Grants == {"a", "b", "c"}
Target(g) == IF g = "c" THEN 2 ELSE 1
GrantSet(slot) == {g \in Grants : Target(g) = slot}
Deadline == 1
RevLimit == 2

\* Each recovery client has one intent at the model's maximum sequence (1).
\* The original and the retry may reach the host in either order.
EmptyOp == [phase |-> "idle", ifRev |-> 0, mode |-> "unleased", original |-> FALSE,
            retry |-> FALSE, retried |-> FALSE, queries |-> 0, commits |-> 0,
            receipt |-> "none"]
WriteInit == [now |-> 0, active |-> Grants,
              rev |-> [slot \in Slots |-> 0], leases |-> [slot \in Slots |-> {}],
              ops |-> [g \in Grants |-> EmptyOp]]

StartWrite(g) ==
    /\ write.ops[g].phase = "idle"
    /\ g \in write.active
    /\ write.now < Deadline
    /\ write' = [write EXCEPT !.ops[g].phase = "waiting",
                              !.ops[g].ifRev = write.rev[Target(g)],
                              !.ops[g].mode = IF write.leases[Target(g)] = {}
                                             THEN "unleased" ELSE "replace",
                              !.ops[g].original = TRUE]

LoseWriteReply(g) ==
    /\ write.ops[g].phase = "waiting"
    /\ write' = [write EXCEPT !.ops[g].phase = "unknown"]

QueryWrite(g) ==
    /\ write.ops[g].phase = "unknown"
    /\ g \in write.active
    /\ write.now < Deadline
    /\ write.ops[g].queries < 2
    /\ write' = [write EXCEPT !.ops[g].queries = @ + 1,
                              !.ops[g].phase = CASE write.ops[g].receipt # "none" -> "settled"
                                                [] write.ops[g].commits = 1 -> "needsRefresh"
                                                [] OTHER -> "notSeen"]

\* The result retention deadline may arrive before the owning grant expires.
ExpireWriteReceipt(g) ==
    /\ g \in write.active
    /\ write.ops[g].receipt # "none"
    /\ write' = [write EXCEPT !.ops[g].receipt = "none"]

ConfirmRefreshedWrite(g) ==
    /\ write.ops[g].phase = "needsRefresh"
    /\ g \in write.active /\ write.now < Deadline
    /\ write' = [write EXCEPT !.ops[g].phase = "spent"]

RetryWrite(g) ==
    /\ write.ops[g].phase = "notSeen"
    /\ ~write.ops[g].retried
    /\ g \in write.active
    /\ write.now < Deadline
    /\ write' = [write EXCEPT !.ops[g].phase = "unknown",
                              !.ops[g].retry = TRUE, !.ops[g].retried = TRUE]

ClearReceipts(ops, grants) ==
    [g \in Grants |-> IF g \in grants THEN [ops[g] EXCEPT !.receipt = "none"] ELSE ops[g]]

HandleWrite(g, copy) ==
    LET op == write.ops[g]
        slot == Target(g)
        accept == g \in write.active /\ write.now < Deadline
                  /\ op.commits = 0 /\ write.rev[slot] < RevLimit
        modeMatches == IF op.mode = "unleased" THEN write.leases[slot] = {}
                       ELSE write.leases[slot] # {} /\ g \notin write.leases[slot]
        changesSlot == accept /\ op.ifRev = write.rev[slot] /\ modeMatches
        nextRev == IF changesSlot THEN write.rev[slot] + 1 ELSE write.rev[slot]
        closing == changesSlot /\ nextRev = RevLimit
        answered == accept /\ ~closing
        processed == [write.ops EXCEPT ![g][copy] = FALSE,
                                       ![g].commits = IF answered THEN @ + 1 ELSE @,
                                       ![g].receipt = IF answered THEN
                                           IF changesSlot THEN "success" ELSE "conflict"
                                           ELSE @]
    IN /\ op[copy]
       /\ write' = [write EXCEPT !.ops = IF closing THEN ClearReceipts(processed, GrantSet(slot))
                                       ELSE processed,
                                 !.rev[slot] = nextRev,
                                 !.leases[slot] = IF closing THEN {}
                                                   ELSE IF changesSlot THEN {g} ELSE @,
                                 !.active = IF closing THEN @ \ GrantSet(slot) ELSE @]

\* One abstract decision combines original reply authorization and matching receipt.
DeliverWriteReply(g) ==
    /\ write.ops[g].phase = "waiting"
    /\ g \in write.active /\ write.now < Deadline
    /\ write.ops[g].receipt \in {"success", "conflict"}
    /\ write' = [write EXCEPT !.ops[g].phase = "settled"]

RevokeWriteGrant ==
    LET nextRev == write.rev[1] + 1
        closing == nextRev = RevLimit
        revoked == IF closing THEN GrantSet(1) ELSE {"a"}
    IN /\ "a" \in write.active
       /\ write' = [write EXCEPT !.rev[1] = nextRev,
                                 !.active = @ \ revoked,
                                 !.leases[1] = @ \ revoked,
                                 !.ops = ClearReceipts(@, revoked)]

ExpireWriteGrants ==
    /\ write.now < Deadline
    /\ write' = [write EXCEPT !.now = Deadline, !.active = {},
                              !.rev = [slot \in Slots |->
                                  IF write.active \cap GrantSet(slot) # {}
                                  THEN write.rev[slot] + 1 ELSE write.rev[slot]],
                              !.leases = [slot \in Slots |-> {}],
                              !.ops = ClearReceipts(@, Grants)]

WriteNext ==
    \/ RevokeWriteGrant
    \/ ExpireWriteGrants
    \/ \E g \in Grants :
         \/ StartWrite(g)
         \/ LoseWriteReply(g)
         \/ QueryWrite(g)
         \/ ExpireWriteReceipt(g)
         \/ ConfirmRefreshedWrite(g)
         \/ RetryWrite(g)
         \/ DeliverWriteReply(g)
         \/ \E copy \in {"original", "retry"} : HandleWrite(g, copy)

\* Slot 1 holds an externally governed value and slot 2 a local baseline.
\* A selected model has one slot. Changing the selection also changes its revision.
EmptyAttempt == [stage |-> "idle", slot |-> 0, selectionRev |-> 0, credentialRev |-> 0]
SendInit == [now |-> 0, trusted |-> TRUE, control |-> "open", grant |-> TRUE,
             credential |-> [slot \in Slots |-> 1], model1 |-> TRUE,
             selected |-> 1, selectionRev |-> 0, attempt |-> EmptyAttempt]

ControllerAccepting == send.control = "open"
SendReady(slot) == send.credential[slot] > 0 /\ (slot = 2 \/ send.model1)
ControlLive == send.trusted /\ send.grant /\ send.now < Deadline
CurrentSelection == send.attempt.slot = send.selected
                    /\ send.attempt.selectionRev = send.selectionRev
CurrentCredential == send.attempt.credentialRev = send.credential[send.attempt.slot]
ControlPermitHeld == send.attempt.slot = 1
                     /\ send.attempt.stage \in {"permitted", "committed"}
ControlRegistered == send.attempt.slot = 1
                     /\ send.attempt.stage \in {"prepared", "permitted", "committed", "admitted"}

PrepareSend ==
    /\ send.attempt.stage = "idle"
    /\ send.selected = 2 \/ ControllerAccepting
    /\ SendReady(send.selected)
    /\ send' = [send EXCEPT !.attempt = [stage |-> "prepared", slot |-> send.selected,
                                        selectionRev |-> send.selectionRev,
                                        credentialRev |-> send.credential[send.selected]]]

TakeSendPermit ==
    /\ send.attempt.stage = "prepared"
    /\ send.attempt.slot = 2 \/ ControllerAccepting
    /\ send' = [send EXCEPT !.attempt.stage = "permitted"]

CommitSend ==
    /\ send.attempt.stage = "permitted"
    /\ CurrentSelection
    /\ CurrentCredential
    /\ SendReady(send.attempt.slot)
    /\ send.attempt.slot = 2 \/ ControlLive
    /\ send' = [send EXCEPT !.attempt.stage = "committed"]

ReleaseSendPermit ==
    /\ send.attempt.stage = "committed"
    /\ send' = [send EXCEPT !.attempt.stage = "admitted"]

\* After provider admission, transport handoff can win against observable cancellation.
DeliverSend ==
    /\ send.attempt.stage = "admitted"
    /\ send' = [send EXCEPT !.attempt.stage = "handedOff"]

FinishSend ==
    /\ send.attempt.stage \in {"prepared", "permitted", "admitted", "handedOff"}
    /\ send' = [send EXCEPT !.attempt.stage = "done"]

ChangeSelection ==
    /\ send.selectionRev < 2
    /\ send' = [send EXCEPT !.selected = IF @ = 1 THEN 2 ELSE 1,
                            !.selectionRev = @ + 1]

DisableModel ==
    /\ send.model1
    /\ send' = [send EXCEPT !.model1 = FALSE]

RotateValue ==
    /\ send.credential[1] = 1
    /\ ControllerAccepting /\ ControlLive
    /\ send' = [send EXCEPT !.credential[1] = 2]

BlockSlot ==
    /\ send.credential[1] > 0
    /\ send' = [send EXCEPT !.credential[1] = 0, !.grant = FALSE]

RevokeSendGrant ==
    /\ send.grant
    /\ send' = [send EXCEPT !.grant = FALSE, !.credential[1] = 0]

AdvanceSendClock ==
    /\ send.now < Deadline
    /\ send' = [send EXCEPT !.now = Deadline]

RequestStop ==
    /\ ControllerAccepting
    /\ send' = [send EXCEPT !.control = "requested"]

ClockFault ==
    /\ send.trusted
    /\ send' = [send EXCEPT !.trusted = FALSE,
                            !.control = IF ControllerAccepting THEN "requested" ELSE @]

SealControl ==
    /\ send.control = "requested"
    /\ ~ControlPermitHeld
    /\ send' = [send EXCEPT !.control = "sealed"]

DrainControl ==
    /\ send.control = "sealed"
    /\ ~ControlRegistered
    /\ send' = [send EXCEPT !.control = "stopped", !.credential[1] = 0, !.grant = FALSE]

SendNext ==
    \/ PrepareSend \/ TakeSendPermit \/ CommitSend \/ ReleaseSendPermit \/ DeliverSend \/ FinishSend
    \/ ChangeSelection \/ DisableModel \/ RotateValue \/ BlockSlot \/ RevokeSendGrant
    \/ AdvanceSendClock \/ RequestStop \/ ClockFault \/ SealControl \/ DrainControl

\* One GetKey confirmation; host and client delivery decisions are separate.
ReadInit == [now |-> 0, localNow |-> 0, allowed |-> TRUE, credentialRev |-> 1,
             stage |-> "approved", approvalUses |-> 0, viewOpen |-> TRUE]
ReadAllowed == read.allowed /\ read.now < Deadline /\ read.credentialRev = 1
ReadViewLive == read.viewOpen /\ read.localNow < Deadline

PrepareRead ==
    /\ read.stage \in {"approved", "discarded", "delivered"}
    /\ ReadViewLive
    /\ read' = [read EXCEPT !.stage = "prepared"]

ConsumeReadApproval ==
    /\ read.stage = "prepared"
    /\ read.approvalUses = 0
    /\ ReadAllowed
    /\ read' = [read EXCEPT !.stage = "copied", !.approvalUses = @ + 1]

SendRead ==
    /\ read.stage = "copied"
    /\ ReadAllowed
    /\ read' = [read EXCEPT !.stage = "transport"]

DeliverRead ==
    /\ read.stage = "transport"
    /\ ReadViewLive
    /\ read' = [read EXCEPT !.stage = "delivered"]

DiscardRead ==
    /\ read.stage \in {"prepared", "copied", "transport"}
    /\ read' = [read EXCEPT !.stage = "discarded"]

ReadNext ==
    \/ PrepareRead \/ ConsumeReadApproval \/ SendRead \/ DeliverRead \/ DiscardRead
    \/ /\ read.viewOpen
       /\ read' = [read EXCEPT !.viewOpen = FALSE]
    \/ /\ read.allowed
       /\ read' = [read EXCEPT !.allowed = FALSE]
    \/ /\ read.credentialRev = 1
       /\ read' = [read EXCEPT !.credentialRev = 2]
    \/ /\ read.now < Deadline
       /\ read' = [read EXCEPT !.now = Deadline]
    \/ /\ read.localNow < Deadline
       /\ read' = [read EXCEPT !.localNow = Deadline]

Init ==
    /\ scenario \in {"write", "send", "read"}
    /\ write = WriteInit
    /\ send = SendInit
    /\ read = ReadInit

Next ==
    \/ /\ scenario = "write" /\ WriteNext /\ UNCHANGED <<scenario, send, read>>
    \/ /\ scenario = "send" /\ SendNext /\ UNCHANGED <<scenario, write, read>>
    \/ /\ scenario = "read" /\ ReadNext /\ UNCHANGED <<scenario, write, send>>

Spec == Init /\ [][Next]_vars

LeaseIsolation ==
    \A slot \in Slots :
        /\ write.leases[slot] \subseteq (write.active \cap GrantSet(slot))
        /\ Cardinality(write.leases[slot]) <= 1
        /\ write.rev[slot] \in 0..RevLimit
        /\ write.rev[slot] = RevLimit => write.active \cap GrantSet(slot) = {}

SingleCommit ==
    \A g \in Grants :
        /\ write.ops[g].commits \in 0..1
        /\ write.ops[g].receipt # "none" =>
             write.ops[g].commits = 1 /\ g \in write.active
        /\ write.ops[g].phase \in {"settled", "needsRefresh", "spent"} =>
             write.ops[g].commits = 1
        /\ write.ops[g].phase = "notSeen" => write.ops[g].queries > 0

StopSafety ==
    /\ send.control \in {"sealed", "stopped"} => ~ControlPermitHeld
    /\ send.control = "stopped" => ~ControlRegistered
    /\ send.credential[2] = 1

LocalReadyAfterStop ==
    scenario = "send" /\ send.control = "stopped" =>
        /\ send.attempt.stage = "idle" /\ send.selected = 2 => ENABLED PrepareSend
        /\ send.attempt.stage = "prepared" /\ send.attempt.slot = 2 => ENABLED TakeSendPermit
        /\ send.attempt.stage = "permitted" /\ send.attempt.slot = 2
           /\ CurrentSelection /\ CurrentCredential => ENABLED CommitSend

SingleRead ==
    /\ read.approvalUses \in 0..1
    /\ read.stage \in {"copied", "transport", "delivered"} => read.approvalUses = 1

WriteStepSafety ==
    /\ \A slot \in Slots : write'.rev[slot] >= write.rev[slot]
    /\ \A g \in Grants :
         /\ write'.ops[g].commits > write.ops[g].commits =>
               /\ g \in write.active /\ write.now < Deadline
               /\ write.ops[g].commits = 0
               /\ write.ops[g].receipt = "none"
         /\ write'.ops[g].phase = "settled" /\ write.ops[g].phase # "settled" =>
               /\ g \in write.active /\ write.now < Deadline
               /\ write.ops[g].receipt \in {"success", "conflict"}
         /\ write'.ops[g].phase = "spent" /\ write.ops[g].phase # "spent" =>
               write.ops[g].phase = "needsRefresh"

SendStepSafety ==
    /\ send'.attempt.stage = "committed" /\ send.attempt.stage # "committed" =>
         /\ send.attempt.stage = "permitted"
         /\ send.attempt.slot \in Slots
         /\ send.attempt.slot = send.selected
         /\ send.attempt.selectionRev = send.selectionRev
         /\ send.attempt.credentialRev = send.credential[send.attempt.slot]
         /\ send.credential[send.attempt.slot] > 0
         /\ send.attempt.slot = 1 =>
               /\ send.model1 /\ send.grant /\ send.trusted /\ send.now < Deadline
    /\ send'.attempt.stage = "permitted" /\ send.attempt.stage # "permitted"
       /\ send.attempt.slot = 1 => send.control = "open"
    /\ send'.attempt.stage = "admitted" /\ send.attempt.stage # "admitted" =>
         send.attempt.stage = "committed"
    /\ send'.attempt.stage = "handedOff" /\ send.attempt.stage # "handedOff" =>
         send.attempt.stage = "admitted"

ReadStepSafety ==
    /\ read'.stage = "copied" /\ read.stage # "copied" =>
         /\ read.stage = "prepared" /\ read.approvalUses = 0
         /\ read.allowed /\ read.now < Deadline /\ read.credentialRev = 1
    /\ read'.stage = "transport" /\ read.stage # "transport" =>
         /\ read.stage = "copied"
         /\ read.allowed /\ read.now < Deadline /\ read.credentialRev = 1
    /\ read'.stage = "delivered" /\ read.stage # "delivered" =>
         /\ read.stage = "transport" /\ read.viewOpen /\ read.localNow < Deadline

StepSafety == [][WriteStepSafety /\ SendStepSafety /\ ReadStepSafety]_vars
=============================================================================
