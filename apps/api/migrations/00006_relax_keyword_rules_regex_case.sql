-- +goose Up
ALTER TABLE keyword_rules
    DROP CONSTRAINT keyword_rules_keyword_normalized;

ALTER TABLE keyword_rules
    ADD CONSTRAINT keyword_rules_keyword_normalized
        CHECK (btrim(keyword) <> '' AND (match_type = 'regex' OR keyword = lower(btrim(keyword))));

-- +goose Down
ALTER TABLE keyword_rules
    DROP CONSTRAINT keyword_rules_keyword_normalized;

ALTER TABLE keyword_rules
    ADD CONSTRAINT keyword_rules_keyword_normalized
        CHECK (btrim(keyword) <> '' AND keyword = lower(btrim(keyword)));
