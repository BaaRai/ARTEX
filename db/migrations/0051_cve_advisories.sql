-- Runtime vulnerability advisories, pulled from external feeds by the
-- vuln-feed watcher (server/vulnfeed_watch.go) and refreshed on a ticker.
--
-- These rows are public records plus feed metadata. The server writes them; a
-- worker never does. A row here is NOT a finding: applicability to a target
-- stays a hypothesis, recorded in cve_asset_candidates, per the version-match
-- rule in agent/worker.go and docs/external-surface-methodology.md.
--
-- source is which feed produced the row, so the same CVE seen in KEV and in
-- cvelistV5 is stored once per feed and reconciled on read.
CREATE TABLE IF NOT EXISTS cve_advisories (
    id                  BIGSERIAL PRIMARY KEY,
    cve_id              TEXT        NOT NULL,
    source              TEXT        NOT NULL
                        CHECK (source IN ('kev','cvelist','nvd','osv')),
    published           TIMESTAMPTZ,
    modified            TIMESTAMPTZ,
    vendor              TEXT        NOT NULL DEFAULT '',
    product             TEXT        NOT NULL DEFAULT '',
    summary             TEXT        NOT NULL DEFAULT '',
    cwes                TEXT[]      NOT NULL DEFAULT '{}',
    cpes                TEXT[]      NOT NULL DEFAULT '{}',
    in_kev              BOOLEAN     NOT NULL DEFAULT FALSE,
    kev_date_added      DATE,
    kev_required_action TEXT        NOT NULL DEFAULT '',
    kev_ransomware      BOOLEAN     NOT NULL DEFAULT FALSE,
    cvss                REAL,
    raw                 JSONB,
    first_seen          TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen           TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (cve_id, source)
);

CREATE INDEX IF NOT EXISTS cve_advisories_cve_id_idx ON cve_advisories (cve_id);
CREATE INDEX IF NOT EXISTS cve_advisories_kev_idx ON cve_advisories (in_kev) WHERE in_kev;
CREATE INDEX IF NOT EXISTS cve_advisories_published_idx ON cve_advisories (published DESC);

-- Candidate advisories for one asset: the watcher matched a stored fingerprint
-- (CPE, product/version, detected technology) against cve_advisories. The
-- watcher never promotes one of these to a finding.
CREATE TABLE IF NOT EXISTS cve_asset_candidates (
    asset_id   BIGINT      NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    cve_id     TEXT        NOT NULL,
    source     TEXT        NOT NULL
               CHECK (source IN ('kev','cvelist','nvd','osv')),
    match_kind TEXT        NOT NULL
               CHECK (match_kind IN ('cpe','package','technology','keyword')),
    matched_on TEXT        NOT NULL DEFAULT '',
    first_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (asset_id, cve_id, source, match_kind)
);

CREATE INDEX IF NOT EXISTS cve_asset_candidates_cve_idx ON cve_asset_candidates (cve_id);
CREATE INDEX IF NOT EXISTS cve_asset_candidates_asset_idx ON cve_asset_candidates (asset_id);

-- Per-feed polling cursor, so a restart resumes where the last run stopped
-- instead of refetching the whole feed.
CREATE TABLE IF NOT EXISTS vulnfeed_cursor (
    feed       TEXT        PRIMARY KEY,
    cursor     TEXT        NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);