----------------------------- MODULE SteamEscrow -----------------------------
EXTENDS Naturals
\* One exact signed order, one Steam offer and one unit of USDC.
\* Keys stand for independent registrations, not individual machines.
VARIABLES steam, signed, allowance, key, proof, issuer, visible, chain,
          finalized, buyer, locked, seller, deposits, refunds, reason
vars == <<steam, signed, allowance, key, proof, issuer, visible, chain,
          finalized, buyer, locked, seller, deposits, refunds, reason>>

Keys == {"A", "B"}
Failures == {"Expired", "Cancelled", "Declined", "GuardCancelled"}
Refundable == Failures \cup {"Reversed"}
FinalSteam == Refundable \cup {"Delivered"}
Terminal == {"Released", "Refunded"}
Init ==
  /\ steam = "Draft" /\ signed = FALSE /\ allowance \in BOOLEAN
  /\ key = "Off" /\ proof = "Empty" /\ issuer = "Off" /\ visible = TRUE
  /\ chain = "None" /\ finalized = FALSE
  /\ buyer = 1 /\ locked = 0 /\ seller = 0
  /\ deposits = 0 /\ refunds = 0 /\ reason = "None"

Ledger == <<chain, finalized, buyer, locked, seller, deposits, refunds, reason>>
Other == <<signed, allowance, key, proof, issuer, visible>>
SteamStep(next) ==
  /\ steam' = next
  /\ UNCHANGED <<Ledger, Other>>

\* The seller follows the extension's finalized-deposit check before acceptance.
\* The Steam offer may close after a pending read but before funding lands.
Steam ==
  \/ /\ steam = "Draft" /\ SteamStep("Pending")
  \/ /\ steam = "Pending" /\ \E failure \in Failures : SteamStep(failure)
  \/ /\ steam = "Pending" /\ finalized /\ chain = "Bound"
     /\ SteamStep("Protected")
  \/ /\ steam = "Protected" /\ SteamStep("Reversed")
  \/ /\ steam = "Protected" /\ SteamStep("Delivered")

Sign ==
  /\ steam = "Pending" /\ chain = "None" /\ ~signed
  /\ signed' = TRUE
  /\ UNCHANGED <<Ledger, steam, allowance, key, proof, issuer, visible>>
Approve ==
  /\ signed /\ ~allowance /\ chain = "None"
  /\ allowance' = TRUE
  /\ UNCHANGED <<Ledger, steam, signed, key, proof, issuer, visible>>

\* A lost connection or an inconsistent read gives no new evidence.
Visibility ==
  /\ visible' = ~visible
  /\ UNCHANGED <<Ledger, steam, signed, allowance, key, proof, issuer>>
Enroll ==
  /\ key = "Off" /\ key' \in Keys
  /\ UNCHANGED <<Ledger, steam, signed, allowance, proof, issuer, visible>>
LoseKey ==
  /\ key \in Keys /\ key' = "Off"
  /\ proof' = "Empty" /\ issuer' = "Off"
  /\ UNCHANGED <<Ledger, steam, signed, allowance, visible>>
AgeProof ==
  /\ proof # "Empty" /\ proof' = "Empty" /\ issuer' = "Off"
  /\ UNCHANGED <<Ledger, steam, signed, allowance, key, visible>>
Read ==
  /\ visible /\ key \in Keys
  /\ \/ (chain = "None" /\ signed /\ steam = "Pending")
     \/ (chain = "Bound" /\ steam \in FinalSteam)
  /\ proof' = steam /\ issuer' = key
  /\ UNCHANGED <<Ledger, steam, signed, allowance, key, visible>>
Valid == key \in Keys /\ issuer = key

\* fundAndBind is atomic. Expired is beyond the Steam fundBy deadline.
Fund ==
  /\ chain = "None" /\ signed /\ allowance /\ Valid /\ proof = "Pending"
  /\ steam # "Expired"
  /\ chain' = "Bound" /\ allowance' = FALSE
  /\ buyer' = buyer - 1 /\ locked' = locked + 1 /\ deposits' = deposits + 1
  /\ UNCHANGED <<steam, signed, key, proof, issuer, visible, finalized, seller, refunds, reason>>
Finalize ==
  /\ chain = "Bound" /\ ~finalized /\ finalized' = TRUE
  /\ UNCHANGED <<chain, buyer, locked, seller, deposits, refunds, reason, steam, Other>>

Resolve(release, via) ==
  /\ chain = "Bound"
  /\ chain' = IF release THEN "Released" ELSE "Refunded"
  /\ locked' = locked - 1
  /\ seller' = IF release THEN seller + 1 ELSE seller
  /\ buyer' = IF release THEN buyer ELSE buyer + 1
  /\ refunds' = IF release THEN refunds ELSE refunds + 1
  /\ reason' = via
  /\ UNCHANGED <<steam, Other, deposits, finalized>>
Submit == Valid /\ proof \in FinalSteam /\ Resolve(proof = "Delivered", "Evidence")
\* resolveByAgreement represents two matching wallet signatures as one input.
Agreement == \E release \in BOOLEAN : Resolve(release, "Joint")

Next == Steam \/ Sign \/ Approve \/ Visibility \/ Enroll \/ LoseKey
        \/ AgeProof \/ Read \/ Fund \/ Finalize \/ Submit \/ Agreement
Spec == Init /\ [][Next]_vars

TypeOK ==
  /\ steam \in {"Draft","Pending","Protected"} \cup FinalSteam
  /\ chain \in {"None","Bound"} \cup Terminal
  /\ proof \in {"Empty","Pending"} \cup FinalSteam
  /\ key \in Keys \cup {"Off"} /\ issuer \in Keys \cup {"Off"}
  /\ reason \in {"None","Evidence","Joint"}
  /\ {visible,signed,allowance,finalized} \subseteq BOOLEAN
Conservation ==
  /\ {buyer, locked, seller} \subseteq 0..1
  /\ buyer + locked + seller = 1
  /\ (chain = "Bound") <=> (locked = 1)
AtMostOnce ==
  /\ deposits \in 0..1 /\ refunds \in 0..1
  /\ deposits = locked + seller + refunds
  /\ (chain = "Released") <=> (seller = 1)
  /\ (chain = "Refunded") <=> (refunds = 1)
Binding == chain # "None" => signed /\ deposits = 1
Authorization ==
  /\ (chain \in Terminal) <=> (reason # "None")
  /\ (reason = "Evidence" /\ chain = "Released") => steam = "Delivered"
  /\ (reason = "Evidence" /\ chain = "Refunded") => steam \in Refundable
AcceptedAfterFinality == steam \in {"Protected","Delivered","Reversed"} => finalized
NoReopen == [][(chain \in Terminal => chain' = chain)]_vars

\* Conditional progress once a supported outcome exists. Require opportunities
\* to read and submit to recur, and a fair actor to use them when available.
Ready == chain = "Bound" /\ steam \in FinalSteam
Available == []<>(visible /\ key \in Keys)
AgingSpec == Spec /\ WF_vars(AgeProof) /\ WF_vars(LoseKey)
FairSpec == AgingSpec /\ Available /\ SF_vars(Read) /\ SF_vars(Submit)
Progress == Ready ~> (chain \in Terminal)

\* Expected counterexamples. Require an actual delivered trade to be stuck.
\* The other actions still run fairly, so the only missing input is explicit.
NoReader == AgingSpec /\ []<>(key \in Keys) /\ SF_vars(Read) /\ SF_vars(Submit)
NoSender == AgingSpec /\ Available /\ SF_vars(Read)
OutageProgress == (Ready /\ steam = "Delivered" /\ ~visible /\ proof # "Delivered")
                    ~> (chain \in Terminal)
SenderProgress == (Ready /\ steam = "Delivered" /\ proof = "Delivered")
                    ~> (chain \in Terminal)
=============================================================================
