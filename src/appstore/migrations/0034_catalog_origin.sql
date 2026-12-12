-- Catalog-derived frameworks and controls get their own origin (bug: a real
-- workspace's PCI DSS and SOC 2 rows were labelled 'sample', which means
-- demonstration data across the product).
--
-- 'catalog' rows come from catalogs/*.json via sync_catalogs(), in sample and
-- real workspaces alike. Only the demo-only extras stay 'sample'.
--
-- Idempotent: the CHECK constraints are found by definition, not by guessed
-- name, dropped and re-added only when they do not already allow 'catalog',
-- and the conversion only touches rows still marked 'sample'. Needs no GRANT:
-- it runs as the migration owner and adds no table.
-- framework_requirements has no origin column, so it is not touched.

DO $$
DECLARE
    target text;
    item record;
BEGIN
    FOREACH target IN ARRAY ARRAY['frameworks', 'controls'] LOOP
        FOR item IN
            SELECT c.conname, pg_get_constraintdef(c.oid) AS definition
            FROM pg_constraint c
            WHERE c.conrelid = ('public.' || target)::regclass
              AND c.contype = 'c'
              AND pg_get_constraintdef(c.oid) LIKE '%origin%'
        LOOP
            IF item.definition NOT LIKE '%catalog%' THEN
                EXECUTE format('ALTER TABLE public.%I DROP CONSTRAINT %I', target, item.conname);
            END IF;
        END LOOP;

        IF NOT EXISTS (
            SELECT 1 FROM pg_constraint c
            WHERE c.conrelid = ('public.' || target)::regclass
              AND c.contype = 'c'
              AND pg_get_constraintdef(c.oid) LIKE '%origin%'
        ) THEN
            EXECUTE format(
                'ALTER TABLE public.%I ADD CONSTRAINT %I CHECK (origin IN (''sample'', ''user'', ''catalog''))',
                target, target || '_origin_check'
            );
        END IF;
    END LOOP;
END $$;

-- Row ids are '<catalog id>::<org id>' (frameworks) and
-- '<catalog id>-<control code>::<org id>' (controls); the catalog ids are the
-- ones in catalogs/index.json.
UPDATE frameworks SET origin = 'catalog'
WHERE origin = 'sample'
  AND (id LIKE 'pci-dss-4::%' OR id LIKE 'soc2::%');

UPDATE controls SET origin = 'catalog'
WHERE origin = 'sample'
  AND (id LIKE 'pci-dss-4-%' OR id LIKE 'soc2-%');
