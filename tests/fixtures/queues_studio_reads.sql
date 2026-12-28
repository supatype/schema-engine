-- What Studio's Queues pages read, printed from packages/studio/src/lib/queues.ts for the queue
-- send_welcome, page 0. Each read starts at a `-- read:` line.
-- read: config
SELECT c.queue, c.partitions, c.attempts, c.handler,
  extract(epoch FROM c.visibility) AS visibility_seconds,
  extract(epoch FROM c.retention) AS retention_seconds,
  coalesce(has_table_privilege(k.oid, 'SELECT')
    AND (SELECT bool_and(has_table_privilege(to_regclass(t), 'SELECT'))
      FROM unnest(ARRAY['topic.share_positions', 'topic.share_records', 'topic.share_dead', 'topic.scheduled']) t)
    AND (pg_has_role(current_user, k.relowner, 'USAGE')
      OR (SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user)), false) AS readable
FROM queues.config c
LEFT JOIN pg_class k ON k.oid = to_regclass(format('%I.%I', 'queues', c.queue || '_q'))
WHERE to_regclass('topic.share_records') IS NOT NULL
ORDER BY c.queue
-- read: messages
SELECT id, state, attempt, returns_at, sent_at, message FROM (
  (SELECT 0 AS part, s.not_before AS due, s.id AS seq, NULL::text AS id, 'delayed' AS state, 0 AS attempt,
    s.not_before AS returns_at, NULL::timestamptz AS sent_at, s.value AS message
  FROM topic.scheduled s
  WHERE s.schema_name = 'queues' AND s.topic = 'send_welcome_q'
  ORDER BY s.not_before, s.id DESC LIMIT 25)
  UNION ALL
  (SELECT 1, NULL::timestamptz, q.seq, q.band::text || ':' || q.log_offset::text,
    CASE WHEN r.state = 'acquired' AND r.lock_until > now() THEN 'received' ELSE 'waiting' END,
    coalesce(r.delivery_count, 0),
    CASE WHEN r.state = 'acquired' AND r.lock_until > now() THEN r.lock_until
         WHEN r.state = 'available' AND r.available_at > now() THEN r.available_at END,
    q.published_at, q.value
  FROM "queues"."send_welcome_q" q
  LEFT JOIN topic.share_positions p ON p.schema_name = 'queues' AND p.topic = 'send_welcome_q' AND p.group_name = 'queues.send_welcome' AND p.owner_role = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = to_regclass('"queues"."send_welcome_q"')) AND p.band = q.band
  LEFT JOIN topic.share_records r ON r.schema_name = 'queues' AND r.topic = 'send_welcome_q' AND r.group_name = 'queues.send_welcome' AND r.owner_role = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = to_regclass('"queues"."send_welcome_q"')) AND r.band = q.band AND r.log_offset = q.log_offset
  WHERE (q.log_offset IS NULL OR q.log_offset >= coalesce((SELECT min(start_offset) FROM topic.share_positions m WHERE m.schema_name = 'queues' AND m.topic = 'send_welcome_q' AND m.group_name = 'queues.send_welcome' AND m.owner_role = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = to_regclass('"queues"."send_welcome_q"'))), 0))
    AND (p.band IS NULL OR q.log_offset IS NULL OR q.log_offset >= p.end_offset OR r.log_offset IS NOT NULL)
  ORDER BY q.published_at DESC, q.seq DESC LIMIT 25)
) m ORDER BY part, due, sent_at DESC, seq DESC LIMIT 25 OFFSET 0
-- read: dead
SELECT d.band::text || ':' || d.log_offset::text AS id, d.reason, d.delivery_count AS attempts, d.archived_at AS died_at,
  d.published_at IS NULL AS gone, d.value AS message
FROM topic.share_dead d WHERE d.schema_name = 'queues' AND d.topic = 'send_welcome_q' AND d.group_name = 'queues.send_welcome' AND d.owner_role = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = to_regclass('"queues"."send_welcome_q"'))
ORDER BY d.archived_at DESC, d.band, d.log_offset LIMIT 25 OFFSET 0
-- read: dead_count
SELECT count(*) AS total, max(archived_at)::text AS newest FROM topic.share_dead d WHERE d.schema_name = 'queues' AND d.topic = 'send_welcome_q' AND d.group_name = 'queues.send_welcome' AND d.owner_role = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = to_regclass('"queues"."send_welcome_q"'))
-- read: dead_ids
SELECT d.band::text || ':' || d.log_offset::text AS id, d.published_at IS NULL AS gone
FROM topic.share_dead d WHERE d.schema_name = 'queues' AND d.topic = 'send_welcome_q' AND d.group_name = 'queues.send_welcome' AND d.owner_role = (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = to_regclass('"queues"."send_welcome_q"')) AND d.archived_at <= 'infinity'
ORDER BY d.archived_at, d.band, d.log_offset LIMIT 1000 OFFSET 0
