-- trust_center.id was a fixed literal ('default') from its original
-- single-tenant design, and it is still the table's PRIMARY KEY (migration
-- 0011 added org_id as a plain column but never moved uniqueness onto it,
-- unlike org_settings in that same migration). Two orgs both inserting a row
-- with id='default' would collide on this primary key. Move the real
-- uniqueness constraint onto org_id, matching org_settings' shape, and drop
-- the PK from id so the code can keep using the 'default' literal for it.
ALTER TABLE trust_center DROP CONSTRAINT trust_center_pkey;
ALTER TABLE trust_center ADD CONSTRAINT trust_center_one_row_per_org UNIQUE (org_id);
