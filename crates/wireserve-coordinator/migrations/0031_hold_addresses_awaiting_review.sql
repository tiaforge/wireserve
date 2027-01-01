-- An address is held back (PLAN.md #273, migration 0021) also when its
-- service goes while waiting for an admin again (PLAN.md M55).
--
-- A declaration that goes past its approval (PLAN.md #315) loses
-- `approved_at` and keeps its address, which phones were exported with
-- while it was approved. 0021's triggers looked at `approved_at` alone, so
-- withdrawing, denying, revoking or deleting then let the address go at
-- once. `approved_ports` says it was approved before: it is set with every
-- approval, kept while the service waits again, and cleared only by a
-- denial, in the statement that also takes the address. A service never
-- approved has neither, and its address is still free at once.
DROP TRIGGER service_address_released_on_delete;
DROP TRIGGER service_address_released_on_update;

CREATE TRIGGER service_address_released_on_delete
AFTER DELETE ON services
WHEN OLD.vip4 IS NOT NULL AND (OLD.approved_at IS NOT NULL OR OLD.approved_ports IS NOT NULL)
BEGIN
    INSERT OR REPLACE INTO released_service_addresses (vip4, node_id, released_at)
    VALUES (OLD.vip4, (SELECT id FROM nodes WHERE id = OLD.node_id), strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
END;

CREATE TRIGGER service_address_released_on_update
AFTER UPDATE OF vip4 ON services
WHEN OLD.vip4 IS NOT NULL AND (OLD.approved_at IS NOT NULL OR OLD.approved_ports IS NOT NULL)
     AND (NEW.vip4 IS NULL OR NEW.vip4 <> OLD.vip4)
BEGIN
    INSERT OR REPLACE INTO released_service_addresses (vip4, node_id, released_at)
    VALUES (OLD.vip4, OLD.node_id, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
END;
