-- Offline cutover check. Require zero results before enabling admin vanish.
-- Check gate and cleanupPending representations, independently of the secondary owner index,
-- flag any disagreement between the SQL gate column and JSON body gate, and flag orphan or
-- stale blob_owners rows that lack a matching canonical blobs row or canonical owner membership.
SELECT b.hash
FROM blobs AS b
WHERE (
  (
    (
      b.gate IS NOT NULL
      OR json_extract(b.body, '$.gate') IS NOT NULL
      OR b.cleanup_pending != 0
      OR (
        json_type(b.body, '$.cleanupPending') IS NOT NULL
        AND json_type(b.body, '$.cleanupPending') NOT IN ('null', 'false')
        AND json_extract(b.body, '$.cleanupPending') NOT IN (0, '')
      )
    )
    AND CASE WHEN json_type(b.body, '$.owners') = 'array' THEN
      -- Explicit arrays take precedence over any stale singular owner.
      json_array_length(b.body, '$.owners') = 0 OR EXISTS (
        SELECT 1 FROM json_each(b.body, '$.owners') AS o
        WHERE o.type != 'text' OR length(o.value) != 64
           OR lower(o.value) GLOB '*[^0-9a-f]*'
      )
    ELSE
      json_type(b.body, '$.owner') IS NOT 'text'
      OR length(json_extract(b.body, '$.owner')) != 64
      OR lower(json_extract(b.body, '$.owner')) GLOB '*[^0-9a-f]*'
    END
  )
  OR (b.gate IS NOT NULL AND (typeof(b.gate) != 'text' OR length(b.gate) = 0))
  OR (
    json_type(b.body, '$.gate') IS NOT NULL
    AND json_type(b.body, '$.gate') != 'null'
    AND (
      json_type(b.body, '$.gate') != 'text'
      OR length(json_extract(b.body, '$.gate')) = 0
    )
  )
  OR (b.gate IS NOT json_extract(b.body, '$.gate'))
)
UNION
SELECT o.hash
FROM blob_owners AS o
LEFT JOIN blobs AS b ON b.hash = o.hash
WHERE b.hash IS NULL
  OR CASE WHEN json_type(b.body, '$.owners') = 'array' THEN
    NOT EXISTS (
      SELECT 1
      FROM json_each(b.body, '$.owners') AS co
      WHERE co.type = 'text'
        AND length(co.value) = 64
        AND lower(co.value) NOT GLOB '*[^0-9a-f]*'
        AND lower(co.value) = o.owner
    )
  ELSE
    json_type(b.body, '$.owner') IS NOT 'text'
    OR length(json_extract(b.body, '$.owner')) != 64
    OR lower(json_extract(b.body, '$.owner')) GLOB '*[^0-9a-f]*'
    OR lower(json_extract(b.body, '$.owner')) != o.owner
  END;
