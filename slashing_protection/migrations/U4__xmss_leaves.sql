CREATE TABLE
IF NOT EXISTS xmss_leaves
(
    validator_id INTEGER PRIMARY KEY NOT NULL,
    next_leaf INTEGER NOT NULL,
    -- An exported key cannot sign here.
    exported BOOLEAN NOT NULL DEFAULT FALSE,
    FOREIGN KEY
(validator_id) REFERENCES validators
(id)
);
