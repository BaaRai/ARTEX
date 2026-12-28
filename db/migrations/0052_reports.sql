CREATE TABLE IF NOT EXISTS report_models (
    key TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    provider TEXT NOT NULL,
    source TEXT NOT NULL,
    source_url TEXT NOT NULL,
    report_type TEXT NOT NULL,
    industry TEXT NOT NULL,
    description TEXT NOT NULL,
    sections JSONB NOT NULL DEFAULT '[]'::jsonb,
    sample_report TEXT NOT NULL DEFAULT '',
    enabled BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_report_models_provider ON report_models(provider);
CREATE INDEX IF NOT EXISTS idx_report_models_report_type ON report_models(report_type);
CREATE INDEX IF NOT EXISTS idx_report_models_industry ON report_models(industry);

CREATE TABLE IF NOT EXISTS report_documents (
    id BIGSERIAL PRIMARY KEY,
    task_id BIGINT NOT NULL DEFAULT 0,
    model_key TEXT NOT NULL REFERENCES report_models(key),
    title TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'generated',
    scope JSONB NOT NULL DEFAULT '[]'::jsonb,
    findings JSONB NOT NULL DEFAULT '[]'::jsonb,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    markdown TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_report_documents_task ON report_documents(task_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_report_documents_model ON report_documents(model_key, created_at DESC);

INSERT INTO report_models(key, name, provider, source, source_url, report_type, industry, description, sections, sample_report, enabled)
VALUES
('bishop-fox-assessment', 'Bishop Fox Assessment', 'Bishop Fox', 'bishopfox', 'https://github.com/BishopFox/public-pentesting-reports', 'security-assessment', 'cross-industry', 'Executive-facing network and application security assessment structure with findings, impact, evidence and remediation.', '["document_control","executive_summary","scope_objectives","methodology","risk_rating","findings_summary","detailed_findings","remediation_roadmap","appendices"]', 'Bishop Fox/Adobe Systems - Coldfusion Security Assessment - Executive Report - 2016.pdf', true),
('juliocesarfort-pentest', 'Julio Cesar Fort Pentest', 'Julio Cesar Fort', 'juliocesarfort', 'https://github.com/juliocesarfort/public-pentesting-reports', 'pentest', 'cross-industry', 'Client-ready penetration test report structure curated from public consulting deliverables.', '["document_control","executive_summary","scope_objectives","methodology","risk_rating","findings_summary","detailed_findings","remediation_roadmap","appendices"]', 'OffensiveSecurity/penetration-testing-sample-report-2013.pdf', true),
('trailofbits-audit', 'Trail of Bits Audit', 'Trail of Bits', 'juliocesarfort', 'https://github.com/juliocesarfort/public-pentesting-reports', 'security-audit', 'software', 'Technical audit structure for protocol, source code and cryptography reviews.', '["document_control","executive_summary","scope_objectives","methodology","risk_rating","findings_summary","detailed_findings","remediation_roadmap","appendices"]', 'TrailOfBits/0x-protocol.pdf', true),
('cure53-audit', 'Cure53 Audit', 'Cure53', 'juliocesarfort', 'https://github.com/juliocesarfort/public-pentesting-reports', 'security-audit', 'web-crypto', 'Detailed audit report structure covering web, mobile and cryptographic implementations.', '["document_control","executive_summary","scope_objectives","methodology","risk_rating","findings_summary","detailed_findings","remediation_roadmap","appendices"]', 'Cure53/1PW-23-Cure53-report-1Password_Mobile.v2.pdf', true),
('nccgroup-assessment', 'NCC Group Assessment', 'NCC Group', 'juliocesarfort', 'https://github.com/juliocesarfort/public-pentesting-reports', 'security-assessment', 'cloud-network', 'Assessment structure for VPN, cloud and network infrastructure reviews.', '["document_control","executive_summary","scope_objectives","methodology","risk_rating","findings_summary","detailed_findings","remediation_roadmap","appendices"]', 'NCCGroup/NCC-Group-Public-Report-VPN-by-Google-One-v1.0.pdf', true),
('consensys-diligence-audit', 'ConsenSys Diligence Audit', 'ConsenSys Diligence', 'juliocesarfort', 'https://github.com/juliocesarfort/public-pentesting-reports', 'smart-contract-audit', 'blockchain', 'Smart contract audit structure with severity ratings, technical analysis and fix validation.', '["document_control","executive_summary","scope_objectives","methodology","risk_rating","findings_summary","detailed_findings","remediation_roadmap","appendices"]', 'Consensys/Diligence/0x-v3-audit-2019-09.pdf', true),
('ioactive-assessment', 'IOActive Assessment', 'IOActive', 'juliocesarfort', 'https://github.com/juliocesarfort/public-pentesting-reports', 'security-assessment', 'hardware-embedded', 'Product security assessment structure for embedded and hardware-facing systems.', '["document_control","executive_summary","scope_objectives","methodology","risk_rating","findings_summary","detailed_findings","remediation_roadmap","appendices"]', 'IOActive/ioactive-bromium-test-report-final.pdf', true),
('pwcompliance-assessment', 'PwC Compliance Assessment', 'PwC', 'juliocesarfort', 'https://github.com/juliocesarfort/public-pentesting-reports', 'compliance-assessment', 'regulated-industry', 'Governance, risk and compliance assessment structure with control observations and remediation.', '["document_control","executive_summary","scope_objectives","methodology","risk_rating","findings_summary","detailed_findings","remediation_roadmap","appendices"]', 'PwC/PwC_-_HM_Revenue_and_Customs.pdf', true)
ON CONFLICT (key) DO NOTHING;

