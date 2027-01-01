-- Which declaration of a service a sign-in is for (PLAN.md M55).
--
-- A session token named the service only, and a name can move: once another
-- node declares it, the tokens its former node saw in its visitors' cookies
-- would be good there. So each declaration has an id of its own, which its
-- tokens carry: made with the row, kept for as long as the row lives, and
-- replaced when its node is issued a new join token
-- (`nodes::reissue_join_token`).
--
-- NULL only inside an INSERT: the trigger fills it in, so no code path can
-- forget it. (ADD COLUMN takes no DEFAULT that differs from row to row.)
ALTER TABLE services ADD COLUMN declaration_id TEXT;

UPDATE services SET declaration_id = lower(hex(randomblob(16)));

CREATE TRIGGER service_declaration_id
AFTER INSERT ON services WHEN NEW.declaration_id IS NULL
BEGIN
    UPDATE services SET declaration_id = lower(hex(randomblob(16))) WHERE id = NEW.id;
END;

-- A ticket too: the node a name leaves saw it in its callback, with the
-- bind cookie that goes with it. One from before is not redeemed; it had a
-- minute left at most.
ALTER TABLE sign_in_tickets ADD COLUMN declaration_id TEXT NOT NULL DEFAULT '';
