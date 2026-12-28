CREATE TABLE IF NOT EXISTS bugbounty_programs (
    task_id BIGINT NOT NULL DEFAULT 0,
    key TEXT NOT NULL,
    name TEXT NOT NULL,
    platform TEXT NOT NULL,
    model TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    safe_harbor TEXT NOT NULL DEFAULT 'none',
    disclosure_policy TEXT NOT NULL DEFAULT 'coordinated',
    bounty_currency TEXT NOT NULL DEFAULT 'USD',
    bounty_min NUMERIC(14,2) NOT NULL DEFAULT 0,
    bounty_max NUMERIC(14,2) NOT NULL DEFAULT 0,
    source TEXT NOT NULL DEFAULT 'template',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (task_id, key)
);

CREATE INDEX IF NOT EXISTS idx_bugbounty_programs_platform ON bugbounty_programs(platform);

CREATE TABLE IF NOT EXISTS bugbounty_scope_assets (
    id BIGSERIAL PRIMARY KEY,
    task_id BIGINT NOT NULL,
    program_key TEXT NOT NULL,
    asset TEXT NOT NULL,
    asset_type TEXT NOT NULL DEFAULT 'web',
    status TEXT NOT NULL DEFAULT 'in_scope',
    max_severity TEXT NOT NULL DEFAULT 'critical',
    notes TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'template',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, program_key, asset)
);

CREATE INDEX IF NOT EXISTS idx_bugbounty_scope_task ON bugbounty_scope_assets(task_id, program_key);
CREATE INDEX IF NOT EXISTS idx_bugbounty_scope_status ON bugbounty_scope_assets(status);

CREATE TABLE IF NOT EXISTS bugbounty_reports (
    id BIGSERIAL PRIMARY KEY,
    task_id BIGINT NOT NULL,
    report_key TEXT NOT NULL,
    program_key TEXT NOT NULL,
    title TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'other',
    severity TEXT NOT NULL DEFAULT 'none',
    status TEXT NOT NULL DEFAULT 'new',
    triage_state TEXT NOT NULL DEFAULT 'untriaged',
    information_tier TEXT NOT NULL DEFAULT '',
    action_criticality TEXT NOT NULL DEFAULT '',
    domain_tier TEXT NOT NULL DEFAULT '',
    disclosure_state TEXT NOT NULL DEFAULT 'private',
    bounty_amount NUMERIC(14,2) NOT NULL DEFAULT 0,
    confidence NUMERIC(4,3) NOT NULL DEFAULT 0.5,
    source TEXT NOT NULL DEFAULT 'artex',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, report_key)
);

CREATE INDEX IF NOT EXISTS idx_bugbounty_reports_task ON bugbounty_reports(task_id, program_key);
CREATE INDEX IF NOT EXISTS idx_bugbounty_reports_status ON bugbounty_reports(status);
CREATE INDEX IF NOT EXISTS idx_bugbounty_reports_category ON bugbounty_reports(category);

CREATE TABLE IF NOT EXISTS bugbounty_reward_tiers (
    code TEXT NOT NULL,
    label TEXT NOT NULL,
    category TEXT NOT NULL,
    domain_tier TEXT NOT NULL DEFAULT '',
    information_tier TEXT NOT NULL DEFAULT '',
    action_criticality TEXT NOT NULL DEFAULT '',
    min_amount NUMERIC(14,2) NOT NULL DEFAULT 0,
    max_amount NUMERIC(14,2) NOT NULL DEFAULT 0,
    source TEXT NOT NULL DEFAULT 'google-vrp-docs',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (code)
);

INSERT INTO bugbounty_programs(task_id, key, name, platform, model, status, safe_harbor, disclosure_policy, bounty_currency, bounty_min, bounty_max, source)
VALUES
    (0, 'hackerone-standard', 'HackerOne Standard Bug Bounty', 'hackerone', 'bug_bounty', 'active', 'gold_standard', 'disclosure_requiring_mutual_agreement', 'USD', 50, 10000, 'hackerone-docs'),
    (0, 'google-vrp-web', 'Google and Alphabet VRP', 'google-vrp', 'vrp', 'active', 'partial', 'coordinated', 'USD', 100, 101010, 'google-vrp-docs'),
    (0, 'google-vrp-ai', 'Google AI VRP', 'google-vrp', 'ai_vrp', 'active', 'partial', 'coordinated', 'USD', 100, 20000, 'google-vrp-docs')
ON CONFLICT (task_id, key) DO NOTHING;

INSERT INTO bugbounty_scope_assets(task_id, program_key, asset, asset_type, status, max_severity, notes, source)
VALUES
    (0, 'hackerone-standard', 'in-scope assets', 'web', 'in_scope', 'critical', 'Define assets, bounty eligibility, environmental score and disclosure policy per program.', 'hackerone-docs'),
    (0, 'hackerone-standard', 'out-of-scope assets', 'web', 'out_of_scope', 'none', 'List assets that must not be tested or reported.', 'hackerone-docs'),
    (0, 'google-vrp-web', '*.google.com', 'web', 'in_scope', 'critical', 'Web services that handle reasonably sensitive user data.', 'google-vrp-docs'),
    (0, 'google-vrp-web', '*.youtube.com', 'web', 'in_scope', 'critical', 'Web services that handle reasonably sensitive user data.', 'google-vrp-docs'),
    (0, 'google-vrp-web', 'third-party sites', 'web', 'out_of_scope', 'none', 'Google-branded sites operated by vendors or partners are not authorized.', 'google-vrp-docs'),
    (0, 'google-vrp-web', 'recent acquisitions', 'web', 'out_of_scope', 'none', 'Newly acquired companies have a six-month blackout period.', 'google-vrp-docs'),
    (0, 'google-vrp-ai', 'AI systems', 'ai', 'in_scope', 'critical', 'Test model behavior, unintended outputs, safety bypasses and robustness issues on owned accounts.', 'google-vrp-docs')
ON CONFLICT (task_id, program_key, asset) DO NOTHING;

INSERT INTO bugbounty_reward_tiers(code, label, category, domain_tier, information_tier, action_criticality, min_amount, max_amount, source)
VALUES
    ('S0', 'Remote code execution', 'server', 'T0-T3b', '', '', 1337, 101010, 'google-vrp-docs'),
    ('S2a', 'Logic flaw, Tier 0 / Critical action', 'server', 'T0-T3b', 'IT0', 'critical', 500, 50000, 'google-vrp-docs'),
    ('S2b', 'Logic flaw, Tier 1 / Impactful action', 'server', 'T0-T3b', 'IT1', 'impactful', 500, 31337, 'google-vrp-docs'),
    ('S2c', 'Logic flaw, Tier 2 / Moderate action', 'server', 'T0-T3b', 'IT2', 'moderate', 200, 7500, 'google-vrp-docs'),
    ('C0', 'Client code execution', 'client', 'T0-T3b', '', '', 200, 20000, 'google-vrp-docs'),
    ('C1a', 'State change, Tier 0 / Critical action', 'client', 'T0-T3b', 'IT0', 'critical', 200, 15000, 'google-vrp-docs'),
    ('C1b', 'State change, Tier 1 / Impactful action', 'client', 'T0-T3b', 'IT1', 'impactful', 100, 5000, 'google-vrp-docs'),
    ('C1c', 'State change, Tier 2 / Moderate action', 'client', 'T0-T3b', 'IT2', 'moderate', 100, 1337, 'google-vrp-docs')
ON CONFLICT (code) DO NOTHING;

