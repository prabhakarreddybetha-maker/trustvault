import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { verifyAuditChain } from '../src/server/audit.ts';
import { createTrustVaultApp, type TrustVaultServer } from '../src/server/app.ts';

describe('TrustVault Security Guarantees (G1–G5)', () => {
  let tempDir: string;
  let server: TrustVaultServer;

  beforeEach(() => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'trustvault-test-'));
    server = createTrustVaultApp({ dataDir: tempDir });
  });

  afterEach(() => {
    server.close();
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  async function signupUser(
    email: string,
    fullName: string,
    password = 'StrongPassword123!',
    claimAdmin = false,
  ) {
    const agent = request.agent(server.app);
    const res = await agent.post('/api/auth/signup').send({
      email,
      fullName,
      password,
      claimAdmin,
    });
    expect(res.status).toBe(201);
    return { agent, user: res.body.user as { id: string; email: string; role: string } };
  }

  async function uploadTextDoc(
    agent: ReturnType<typeof request.agent>,
    filename = 'secret-q4.txt',
    content = 'TOP SECRET FINANCIALS Q4',
    mimeType = 'text/plain',
  ) {
    const res = await agent
      .post('/api/documents')
      .attach('file', Buffer.from(content, 'utf8'), { filename, contentType: mimeType });
    expect(res.status).toBe(201);
    return res.body.document as { id: string; originalName: string };
  }

  it('G1: Unauthenticated and unauthorized users cannot list, view, or download unshared documents', async () => {
    const alice = await signupUser('alice@corp.test', 'Alice Owner');
    const bob = await signupUser('bob@corp.test', 'Bob Intruder');

    const doc = await uploadTextDoc(alice.agent, 'board-memo.txt', 'Confidential Board Memo');

    // Unauthenticated request refused
    const unauthRes = await request(server.app).get(`/api/documents/${doc.id}/view`);
    expect(unauthRes.status).toBe(401);

    // Bob's document list does not contain Alice's private document
    const bobList = await bob.agent.get('/api/documents');
    expect(bobList.status).toBe(200);
    expect(bobList.body.owned).toHaveLength(0);
    expect(bobList.body.sharedWithMe).toHaveLength(0);

    // Bob guesses exact document ID on metadata, view, and download endpoints -> all 403
    const bobMeta = await bob.agent.get(`/api/documents/${doc.id}`);
    expect(bobMeta.status).toBe(403);

    const bobView = await bob.agent.get(`/api/documents/${doc.id}/view`);
    expect(bobView.status).toBe(403);

    const bobDownload = await bob.agent.get(`/api/documents/${doc.id}/download`);
    expect(bobDownload.status).toBe(403);
  });

  it('G2: Revoking access immediately blocks document ID, direct view/download, and share token links', async () => {
    const alice = await signupUser('alice@corp.test', 'Alice Owner');
    const bob = await signupUser('bob@corp.test', 'Bob Recipient');

    const doc = await uploadTextDoc(alice.agent, 'merger-plan.txt', 'Project Horizon Merger');

    const shareRes = await alice.agent.post(`/api/documents/${doc.id}/shares`).send({
      recipientEmail: 'bob@corp.test',
      permission: 'download',
    });
    expect(shareRes.status).toBe(201);
    const { id: shareId, shareToken } = shareRes.body.share as {
      id: string;
      shareToken: string;
    };

    // Bob can view & download via both document ID and share token while active
    expect((await bob.agent.get(`/api/documents/${doc.id}/view`)).status).toBe(200);
    expect((await bob.agent.get(`/api/documents/${doc.id}/download`)).status).toBe(200);
    expect((await bob.agent.get(`/api/shares/token/${shareToken}/view`)).status).toBe(200);
    expect((await bob.agent.get(`/api/shares/token/${shareToken}/download`)).status).toBe(200);

    // Alice revokes Bob's access
    const revokeRes = await alice.agent.delete(`/api/documents/${doc.id}/shares/${shareId}`);
    expect(revokeRes.status).toBe(200);

    // Every single path is immediately refused with 403
    expect((await bob.agent.get(`/api/documents/${doc.id}`)).status).toBe(403);
    expect((await bob.agent.get(`/api/documents/${doc.id}/view`)).status).toBe(403);
    expect((await bob.agent.get(`/api/documents/${doc.id}/download`)).status).toBe(403);
    expect((await bob.agent.get(`/api/shares/token/${shareToken}`)).status).toBe(403);
    expect((await bob.agent.get(`/api/shares/token/${shareToken}/view`)).status).toBe(403);
    expect((await bob.agent.get(`/api/shares/token/${shareToken}/download`)).status).toBe(403);

    const bobListAfter = await bob.agent.get('/api/documents');
    expect(bobListAfter.body.sharedWithMe).toHaveLength(0);
  });

  it('G2 (Link Forwarding Defense): Share tokens are bound to the authenticated recipient', async () => {
    const alice = await signupUser('alice@corp.test', 'Alice');
    const bob = await signupUser('bob@corp.test', 'Bob');
    const eve = await signupUser('eve@corp.test', 'Eve');

    const doc = await uploadTextDoc(alice.agent, 'payroll.csv', 'emp,salary\nbob,100k');
    const shareRes = await alice.agent.post(`/api/documents/${doc.id}/shares`).send({
      recipientEmail: 'bob@corp.test',
      permission: 'download',
    });
    const { shareToken } = shareRes.body.share as { shareToken: string };

    // Eve steals Bob's share token and calls the server while logged in as Eve -> refused 403
    expect((await eve.agent.get(`/api/shares/token/${shareToken}/view`)).status).toBe(403);
    expect((await eve.agent.get(`/api/shares/token/${shareToken}/download`)).status).toBe(403);
  });

  it('G3: View-only permission allows inline view but refuses download on both document and share-token routes', async () => {
    const alice = await signupUser('alice@corp.test', 'Alice');
    const bob = await signupUser('bob@corp.test', 'Bob');

    const doc = await uploadTextDoc(alice.agent, 'nda.txt', 'Non-disclosure terms');
    const shareRes = await alice.agent.post(`/api/documents/${doc.id}/shares`).send({
      recipientEmail: 'bob@corp.test',
      permission: 'view',
    });
    const { shareToken } = shareRes.body.share as { shareToken: string };

    // View succeeds with inline + no-store headers
    const viewRes = await bob.agent.get(`/api/documents/${doc.id}/view`);
    expect(viewRes.status).toBe(200);
    expect(viewRes.text).toBe('Non-disclosure terms');
    expect(viewRes.headers['content-disposition']).toContain('inline');
    expect(viewRes.headers['cache-control']).toContain('no-store');

    // Download refused with 403 on both direct ID and share token
    const dlDocRes = await bob.agent.get(`/api/documents/${doc.id}/download`);
    expect(dlDocRes.status).toBe(403);

    const dlTokenRes = await bob.agent.get(`/api/shares/token/${shareToken}/download`);
    expect(dlTokenRes.status).toBe(403);
  });

  it('G4: Only the document owner (or admin) can inspect shares, share, revoke, or delete', async () => {
    const alice = await signupUser('alice@corp.test', 'Alice');
    const bob = await signupUser('bob@corp.test', 'Bob');
    const charlie = await signupUser('charlie@corp.test', 'Charlie');

    const doc = await uploadTextDoc(alice.agent, 'roadmap.txt', '2027 Product Roadmap');

    // Grant Bob full 'download' permission — Bob is still NOT the owner!
    const shareRes = await alice.agent.post(`/api/documents/${doc.id}/shares`).send({
      recipientEmail: 'bob@corp.test',
      permission: 'download',
    });
    const { id: bobShareId } = shareRes.body.share as { id: string };

    // Bob cannot inspect shares, share with Charlie, upgrade/change shares, revoke, or delete
    expect((await bob.agent.get(`/api/documents/${doc.id}/shares`)).status).toBe(403);
    expect(
      (
        await bob.agent.post(`/api/documents/${doc.id}/shares`).send({
          recipientEmail: 'charlie@corp.test',
          permission: 'view',
        })
      ).status,
    ).toBe(403);
    expect(
      (
        await bob.agent
          .patch(`/api/documents/${doc.id}/shares/${bobShareId}`)
          .send({ permission: 'view' })
      ).status,
    ).toBe(403);
    expect((await bob.agent.delete(`/api/documents/${doc.id}/shares/${bobShareId}`)).status).toBe(
      403,
    );
    expect((await bob.agent.delete(`/api/documents/${doc.id}`)).status).toBe(403);

    // Charlie (stranger) also cannot manage or delete
    expect((await charlie.agent.delete(`/api/documents/${doc.id}`)).status).toBe(403);

    // Public signup cannot escalate to admin after first admin exists
    const admin = await signupUser('admin@corp.test', 'Admin', 'StrongPassword123!', true);
    expect(admin.user.role).toBe('admin');

    const secondAdminAttempt = await request(server.app).post('/api/auth/signup').send({
      email: 'attacker@corp.test',
      fullName: 'Attacker',
      password: 'StrongPassword123!',
      claimAdmin: true,
    });
    expect(secondAdminAttempt.status).toBe(403);
  });

  it('G5: Audit trail logs every action once, blocks edits/deletes, and detects DB tampering via SHA-256 chain', async () => {
    const alice = await signupUser('alice@corp.test', 'Alice');
    const bob = await signupUser('bob@corp.test', 'Bob');

    const doc = await uploadTextDoc(alice.agent, 'audit-target.txt', 'Sensitive payload');

    const shareRes = await alice.agent.post(`/api/documents/${doc.id}/shares`).send({
      recipientEmail: 'bob@corp.test',
      permission: 'download',
    });
    const shareId = shareRes.body.share.id as string;

    await bob.agent.get(`/api/documents/${doc.id}/view`);
    await bob.agent.get(`/api/documents/${doc.id}/download`);
    await alice.agent.delete(`/api/documents/${doc.id}/shares/${shareId}`);

    // Bob cannot view Alice's document audit log (owner or admin only)
    const bobAudit = await bob.agent.get(`/api/audit?documentId=${doc.id}`);
    expect(bobAudit.status).toBe(200);
    expect(bobAudit.body.entries).toHaveLength(0);

    // Alice sees exact sequence of actions on her document
    const aliceAudit = await alice.agent.get(`/api/audit?documentId=${doc.id}`);
    expect(aliceAudit.status).toBe(200);
    const actions = (aliceAudit.body.entries as Array<{ action: string }>)
      .map((e) => e.action)
      .reverse();
    expect(actions).toEqual(['UPLOAD', 'SHARE', 'VIEW', 'DOWNLOAD', 'REVOKE']);

    // HTTP edits/deletes on /api/audit are refused with 405
    expect((await alice.agent.put('/api/audit')).status).toBe(405);
    expect((await alice.agent.patch('/api/audit/1')).status).toBe(405);
    expect((await alice.agent.delete('/api/audit/1')).status).toBe(405);

    // Verify cryptographic hash chain is intact
    const verifyRes = await alice.agent.get('/api/audit/verify');
    expect(verifyRes.status).toBe(200);
    expect(verifyRes.body.valid).toBe(true);

    // SQLite database triggers block UPDATE and DELETE directly at DB layer
    expect(() => {
      server.dbCtx.db.prepare("UPDATE audit_logs SET action = 'LOGIN' WHERE seq = 1").run();
    }).toThrow(/append-only/i);

    expect(() => {
      server.dbCtx.db.prepare('DELETE FROM audit_logs WHERE seq = 1').run();
    }).toThrow(/append-only/i);

    // Simulate catastrophic DB tampering (dropping trigger + altering row) -> chain verifier detects exact seq!
    server.dbCtx.db.exec('DROP TRIGGER prevent_audit_update;');
    server.dbCtx.db.prepare("UPDATE audit_logs SET actor_email = 'forged@evil.test' WHERE seq = 2").run();
    const afterTamper = verifyAuditChain(server.dbCtx.db);
    expect(afterTamper.valid).toBe(false);
    expect(afterTamper.brokenAtSeq).toBe(2);
  });

  it('Hardening: Neutralizes stored XSS in uploaded HTML/SVG and blocks cross-site origin mutations', async () => {
    const alice = await signupUser('alice@corp.test', 'Alice');

    const htmlDoc = await uploadTextDoc(
      alice.agent,
      'report.html',
      '<script>alert("xss")</script>',
      'text/html',
    );
    const viewHtml = await alice.agent.get(`/api/documents/${htmlDoc.id}/view`);
    expect(viewHtml.status).toBe(200);
    expect(viewHtml.headers['content-type']).toContain('text/plain');
    expect(viewHtml.headers['x-content-type-options']).toBe('nosniff');

    // Cross-site Origin header on cookie-authenticated POST is blocked (CSRF defense)
    const csrfAttempt = await alice.agent
      .post(`/api/documents/${htmlDoc.id}/shares`)
      .set('Origin', 'https://evil-attacker.example')
      .send({ recipientEmail: 'anyone@corp.test', permission: 'view' });
    expect(csrfAttempt.status).toBe(403);
  });
});
