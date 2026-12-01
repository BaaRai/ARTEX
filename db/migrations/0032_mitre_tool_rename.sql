UPDATE tools
SET key = 'mitre_' || key
WHERE key LIKE 'atlas_%'
   OR key LIKE 'capec_%'
   OR key LIKE 'd3fend_%'
   OR key LIKE 'emb3d_%'
   OR key LIKE 'engage_%'
   OR key LIKE 'fight_%';

UPDATE tool_usage
SET tool_key = 'mitre_' || tool_key
WHERE tool_key LIKE 'atlas_%'
   OR tool_key LIKE 'capec_%'
   OR tool_key LIKE 'd3fend_%'
   OR tool_key LIKE 'emb3d_%'
   OR tool_key LIKE 'engage_%'
   OR tool_key LIKE 'fight_%';

UPDATE agent_triggers
SET tool_names = regexp_replace(
    regexp_replace(
    regexp_replace(
    regexp_replace(
    regexp_replace(
    regexp_replace(tool_names, '(^|[^[:alnum:]_])atlas_', '\1mitre_atlas_', 'g'),
                                 '(^|[^[:alnum:]_])capec_', '\1mitre_capec_', 'g'),
                                 '(^|[^[:alnum:]_])d3fend_', '\1mitre_d3fend_', 'g'),
                                 '(^|[^[:alnum:]_])emb3d_', '\1mitre_emb3d_', 'g'),
                                 '(^|[^[:alnum:]_])engage_', '\1mitre_engage_', 'g'),
                                 '(^|[^[:alnum:]_])fight_', '\1mitre_fight_', 'g')
WHERE tool_names ~ '(^|[^[:alnum:]_])(atlas|capec|d3fend|emb3d|engage|fight)_';
