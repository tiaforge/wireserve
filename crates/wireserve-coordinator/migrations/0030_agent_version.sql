-- The version each node's agent runs, as its last poll said (PLAN.md M53).
-- NULL for a device, and for an agent from before agents said so.
ALTER TABLE nodes ADD COLUMN agent_version TEXT;
