import unittest

from src.appstore import documents as api
from src.appstore.admin import bootstrap_admin
from src.appstore.store import AppStore
from tests.pg_helper import migrated_database, test_dsn

# ponytail: seeder.seed() runs through policies.py, which still uses sqlite
# '?' placeholders (Task 11's territory, not yet ported). Every prior module's
# tests hit this same blocker, so this module's fixture builds its own
# minimal per-org admin via bootstrap_admin instead of the full seed pipeline.


class DocumentsTestCase(unittest.TestCase):
    def setUp(self):
        self.dsn = test_dsn()
        migrated_database(self.dsn)
        self.store = AppStore(self.dsn)
        self.store.migrate()
        with self.store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
                self.org_a = str(cur.fetchone()["id"])
                cur.execute("INSERT INTO org (name) VALUES ('Org B') RETURNING id")
                self.org_b = str(cur.fetchone()["id"])
            connection.commit()
        admin_a = bootstrap_admin(self.store, "Venkatesh A", "venkatesh-a@example.com", "hunter2fooBar!", org_id=self.org_a)
        admin_b = bootstrap_admin(self.store, "Venkatesh B", "venkatesh-b@example.com", "hunter2fooBar!", org_id=self.org_b)
        self.admin_a = self.store.actor_from_user_id(org_id=self.org_a, user_id=admin_a["id"])
        self.admin_b_id = admin_b["id"]

    def test_documents_are_isolated_per_org(self):
        api.create_document(self.store, self.admin_a, self.org_a, {"title": "SOC 2 Report", "kind": "evidence"})
        docs_a = api.list_documents(self.store, self.admin_a, self.org_a)
        admin_b = self.store.actor_from_user_id(org_id=self.org_b, user_id=self.admin_b_id)
        docs_b = api.list_documents(self.store, admin_b, self.org_b)
        self.assertEqual(len(docs_a), 1)
        self.assertEqual(len(docs_b), 0)

    def test_full_lifecycle(self):
        doc = api.create_document(self.store, self.admin_a, self.org_a,
                                   {"title": "Firewall Config", "content": "rules here"})
        doc_id = doc["id"]
        self.assertEqual(doc["status"], "draft")
        doc = api.activate(self.store, self.admin_a, self.org_a, doc_id)
        self.assertEqual(doc["status"], "current")
        doc = api.renew(self.store, self.admin_a, self.org_a, doc_id)
        self.assertEqual(doc["status"], "current")
        doc = api.archive(self.store, self.admin_a, self.org_a, doc_id)
        self.assertEqual(doc["status"], "archived")
        doc = api.restore(self.store, self.admin_a, self.org_a, doc_id)
        self.assertEqual(doc["status"], "draft")
        result = api.delete_document(self.store, self.admin_a, self.org_a, doc_id)
        self.assertEqual(result["deleted"], doc_id)

    def test_get_document_does_not_leak_across_orgs(self):
        doc = api.create_document(self.store, self.admin_a, self.org_a, {"title": "Only In A"})
        admin_b = self.store.actor_from_user_id(org_id=self.org_b, user_id=self.admin_b_id)
        with self.assertRaises(Exception):
            api.get_document(self.store, admin_b, self.org_b, doc["id"])


if __name__ == "__main__":
    unittest.main()
