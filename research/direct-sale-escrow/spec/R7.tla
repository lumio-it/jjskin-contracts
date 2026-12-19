-------------------------------- MODULE R7 ---------------------------------
EXTENDS SteamEscrow
\* Compose the actual single-offer transition system with two verifier versions.
\* A is the seller's signed quote. B can be published at any point.
\* The third move is enabled after A -> B -> A. Old grants remain available.
VARIABLES published, version, epoch, sellerGrants, buyerGrants, applied, stamp, afterSwitch
policy == <<published, version, epoch, sellerGrants, buyerGrants, applied>>
recorded == <<stamp, afterSwitch>>
all == <<vars, policy, recorded>>
epochs == 0..3
versions == {"A","B"}
target == IF version = "A" THEN "B" ELSE "A"
Empty == <<"Off", 0>>
Current == <<version, epoch>>
\* A grant denotes a valid, unexpired signature on this order and transition.
\* Retaining a stale grant lets TLC try it even after switching back to A.
grant == <<version,target,epoch>>
Init7 ==
    /\ Init /\ published = {"A"} /\ version = "Off" /\ epoch = 0
    /\ sellerGrants = {} /\ buyerGrants = {} /\ applied = <<>>
    /\ stamp = Empty /\ afterSwitch = FALSE
Publish ==
    /\ "B" \notin published /\ published' = published \cup {"B"}
    /\ UNCHANGED <<vars,version,epoch,sellerGrants,buyerGrants,applied,recorded>>
Consent ==
    /\ chain = "Bound" /\ target \in published /\ epoch < 3
    /\ \/ /\ sellerGrants' = sellerGrants \cup {grant} /\ UNCHANGED buyerGrants
       \/ /\ buyerGrants' = buyerGrants \cup {grant} /\ UNCHANGED sellerGrants
    /\ UNCHANGED <<vars,published,version,epoch,applied,recorded>>
Move ==
    /\ chain = "Bound" /\ target \in published /\ epoch < 3
    /\ \E s \in sellerGrants, b \in buyerGrants :
         /\ s = grant /\ b = grant /\ applied' = <<s,b>>
    /\ version' = target /\ epoch' = epoch + 1
    /\ afterSwitch' = FALSE
    /\ UNCHANGED <<vars,published,sellerGrants,buyerGrants,stamp>>
\* One active registration at a time. Its label represents the enrolled version.
\* The observer can sign an epoch supplied by a client before a switch.
Read7 ==
    /\ Read /\ UNCHANGED policy
    /\ stamp' \in {key} \X epochs /\ afterSwitch' = TRUE
    /\ chain = "None" => stamp'[2] = 0
Pin ==
    /\ Fund /\ stamp = <<"A",0>> /\ version' = "A"
    /\ UNCHANGED <<published,epoch,sellerGrants,buyerGrants,applied,recorded>>
Submit7 ==
    /\ Submit /\ key = version /\ stamp = Current /\ afterSwitch
    /\ UNCHANGED <<policy,recorded>>
Next7 ==
    \/ Publish \/ Consent \/ Move \/ Pin \/ Read7 \/ Submit7
    \/ /\ Steam \/ Sign \/ Approve \/ Visibility \/ (Enroll /\ key' \in published) \/ LoseKey \/ AgeProof \/ Finalize \/ Agreement
       /\ UNCHANGED <<policy,recorded>>
Spec7 == Init7 /\ [][Next7]_all

Pinned ==
    /\ published \subseteq versions /\ epoch \in epochs
    /\ key \in published \cup {"Off"}
    /\ (version = "Off") <=> (chain = "None")
    /\ chain # "None" => version \in published /\ version = (IF epoch \in {1,3} THEN "B" ELSE "A")
NoForcedChange == [][
    /\ published \subseteq published'
    /\ (chain # "None" /\ Current' # Current) =>
        /\ chain = "Bound" /\ grant \in sellerGrants /\ grant \in buyerGrants
        /\ applied' = <<grant,grant>>
        /\ version' = target /\ epoch' = epoch + 1 /\ UNCHANGED vars
    /\ (chain = "None" /\ chain' = "Bound") => (stamp = <<"A",0>> /\ key = "A")
    /\ (chain = "Bound" /\ reason' = "Evidence") => (stamp = Current /\ key = version /\ afterSwitch)
    /\ (chain \in Terminal) => (chain' = chain /\ Current' = Current)
]_all
\* Eventual progress requires usable reads for the selected version, even
\* after migration, plus an actor willing to submit a still-valid proof.
ReadCurrent == Read7 /\ stamp' = Current
Readers7 == WF_vars(AgeProof) /\ WF_vars(LoseKey)
            /\ SF_all(ReadCurrent) /\ SF_all(Submit7)
Fair7 == Spec7 /\ Readers7 /\ []<>(~Ready \/ (visible /\ key = version))
\* Having some available reader cannot guarantee settlement of an order pinned to B.
\* After migration the seller is offline and cannot sign a return grant.
OnlyA == Next7 /\ key' # "B" /\ (epoch > 0 => UNCHANGED sellerGrants)
NoVersion == Init7 /\ [][OnlyA]_all /\ Readers7 /\ []<>(visible /\ key = "A")
VersionProgress == (Ready /\ steam = "Delivered" /\ epoch = 1) ~> (chain \in Terminal)
=============================================================================
