"use client";

import { FormEvent, useEffect, useState } from "react";

type Organization = {
  id: number;
  name: string;
  code: string;
  status: string;
};

export default function Home() {
  const [organizations, setOrganizations] = useState<Organization[]>([]);
  const [name, setName] = useState("");
  const [code, setCode] = useState("");
  const [error, setError] = useState("");

  async function load() {
    const response = await fetch("/api/organizations");
    if (!response.ok) throw new Error("Unable to load organizations");
    const data = await response.json();
    setOrganizations(data.items);
  }

  useEffect(() => {
    void load().catch((cause: Error) => setError(cause.message));
  }, []);

  async function createOrganization(event: FormEvent) {
    event.preventDefault();
    setError("");
    const response = await fetch("/api/organizations", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name, code }),
    });
    if (!response.ok) {
      setError("Unable to create organization");
      return;
    }
    setName("");
    setCode("");
    await load();
  }

  return (
    <main className="shell">
      <aside>
        <div className="brand">
          <span className="brandMark">A</span>
          <div>
            <strong>ACHILIS</strong>
            <small>Engineering Intelligence</small>
          </div>
        </div>
        <nav>
          <a className="active" href="/">Overview</a>
          <a href="/projects">Projects</a>
          <a href="/groups">Groups</a>
          <a href="/documents">Documents</a>
          <a href="/cad">CAD Intelligence</a>
          <a href="/reviews">Reviews</a>
        </nav>
      </aside>

      <section className="workspace">
        <header>
          <div>
            <p className="eyebrow">CONTROL ROOM</p>
            <h1>Engineering workspace</h1>
          </div>
          <button className="primary">Create project</button>
        </header>

        {error && <div className="error">{error}</div>}

        <div className="grid">
          <article className="card metric">
            <span>Organizations</span>
            <strong>{organizations.length}</strong>
          </article>
          <article className="card metric">
            <span>Active projects</span>
            <strong>—</strong>
          </article>
          <article className="card metric">
            <span>Pending reviews</span>
            <strong>—</strong>
          </article>
          <article className="card metric">
            <span>Upcoming deadlines</span>
            <strong>—</strong>
          </article>
        </div>

        <section className="card create">
          <div>
            <p className="eyebrow">FOUNDATION</p>
            <h2>Organizations</h2>
          </div>
          <form onSubmit={createOrganization}>
            <input
              aria-label="Organization name"
              placeholder="Organization name"
              value={name}
              onChange={(event) => setName(event.target.value)}
              required
            />
            <input
              aria-label="Organization code"
              placeholder="Code"
              value={code}
              onChange={(event) => setCode(event.target.value)}
              required
            />
            <button type="submit">Add organization</button>
          </form>
          <div className="table">
            {organizations.map((organization) => (
              <div className="row" key={organization.id}>
                <span>{organization.name}</span>
                <code>{organization.code}</code>
                <span className="status">{organization.status}</span>
              </div>
            ))}
            {organizations.length === 0 && <div className="empty">No organizations yet</div>}
          </div>
        </section>
      </section>

      <style jsx>{`
        .shell { min-height: 100vh; display: grid; grid-template-columns: 230px 1fr; }
        aside { border-right: 1px solid var(--line); padding: 28px 18px; background: #091522; }
        .brand { display: flex; align-items: center; gap: 10px; margin: 0 8px 36px; }
        .brandMark { display:grid; place-items:center; width:38px; height:38px; border:1px solid var(--accent); color:var(--accent); border-radius:10px; font-weight:800; }
        .brand div { display:flex; flex-direction:column; }
        .brand small { color:var(--muted); margin-top:2px; }
        nav { display:flex; flex-direction:column; gap:6px; }
        nav a { color:var(--muted); text-decoration:none; padding:10px 12px; border-radius:8px; }
        nav a.active, nav a:hover { color:var(--text); background:var(--panel-2); }
        .workspace { padding:34px 42px; max-width:1380px; width:100%; }
        header { display:flex; justify-content:space-between; align-items:center; margin-bottom:28px; }
        h1,h2,p { margin:0; }
        h1 { font-size:30px; }
        h2 { font-size:21px; }
        .eyebrow { color:var(--accent); font-size:11px; letter-spacing:.16em; margin-bottom:7px; }
        .primary, form button { border:0; border-radius:8px; background:var(--accent); color:#06130f; padding:10px 14px; font-weight:700; cursor:pointer; }
        .grid { display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:14px; margin-bottom:14px; }
        .card { background:var(--panel); border:1px solid var(--line); border-radius:12px; }
        .metric { padding:18px; display:flex; flex-direction:column; gap:12px; }
        .metric span { color:var(--muted); font-size:13px; }
        .metric strong { font-size:28px; }
        .create { padding:20px; }
        form { display:flex; gap:8px; margin:18px 0; }
        input { min-width:0; border:1px solid var(--line); background:var(--bg); color:var(--text); border-radius:8px; padding:10px 12px; }
        input:first-child { flex:1; }
        .table { border-top:1px solid var(--line); }
        .row { display:grid; grid-template-columns:1fr 160px 100px; align-items:center; min-height:48px; border-bottom:1px solid var(--line); }
        code { color:var(--accent-2); }
        .status { color:var(--accent); }
        .empty { color:var(--muted); padding:24px 0; }
        .error { margin-bottom:14px; border:1px solid #b85d62; color:#ffb1b4; background:#32171d; border-radius:8px; padding:10px 12px; }
        @media (max-width:900px) {
          .shell { grid-template-columns:1fr; }
          aside { border-right:0; border-bottom:1px solid var(--line); }
          nav { display:grid; grid-template-columns:repeat(3,1fr); }
          .workspace { padding:24px 18px; }
          .grid { grid-template-columns:repeat(2,minmax(0,1fr)); }
        }
      `}</style>
    </main>
  );
}
