ALTER TABLE user_wireguard_actions
 DROP CONSTRAINT user_wireguard_actions_kind_check,
 DROP CONSTRAINT user_wireguard_action_kind_proofs,
 ADD CONSTRAINT user_wireguard_actions_kind_check CHECK(kind IN ('change','delete','rekey','retry','hold')),
 ADD CONSTRAINT user_wireguard_action_kind_proofs CHECK(
  (kind='rekey' AND cardinality(parent_ids)=1 AND cardinality(future_ids)=1 AND future_parents[1]=parent_ids[1] AND future_ids[1]<>parent_ids[1])
  OR (kind IN('change','delete','hold') AND cardinality(future_ids)=0)
  OR (kind='retry' AND cardinality(parent_ids)=1 AND cardinality(future_ids)=0));
