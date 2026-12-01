-- Accusés de réception messagerie (cahier §2.4).
-- Une ligne par (message, destinataire) : le récepteur marque `read_at`
-- (lire marque aussi `delivered_at`) — l'émetteur consulte qui a lu quoi.
CREATE TABLE message_receipts (
    message_id   UUID NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    user_id      UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    delivered_at TIMESTAMPTZ,
    read_at      TIMESTAMPTZ,
    PRIMARY KEY (message_id, user_id)
);
CREATE INDEX idx_receipts_msg ON message_receipts(message_id);
CREATE INDEX idx_receipts_user ON message_receipts(user_id);
