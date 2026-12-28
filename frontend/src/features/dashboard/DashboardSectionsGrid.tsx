import { Card } from "../../components/ui/LayoutPrimitives";

const SECTIONS_BD: ReadonlyArray<{ title: string; emptyCopy: string }> = [
  { title: "Key Judgments", emptyCopy: "No verified analyst judgments recorded yet." },
  { title: "Top Threat Actors", emptyCopy: "No corroborated threat actor activity in window." },
  { title: "Top Malware Families", emptyCopy: "No malware family observations in window." },
  { title: "Active Hunt Queue", emptyCopy: "No active hunts queued. Promote an indicator to start." },
  { title: "Recent Correlations", emptyCopy: "No cross-entity correlations confirmed yet." },
  { title: "Critical Vulnerabilities", emptyCopy: "No critical CVEs/KEV matches in scope." },
  { title: "Recent Notifications", emptyCopy: "No unread notifications." },
  { title: "Saved Analyst Tasks", emptyCopy: "No saved analyst tasks pending." },
];

export function DashboardSectionsGrid() {
  return (
    <div
      aria-label="Dashboard intelligence sections"
      style={{
        display: "grid",
        gridTemplateColumns: "repeat(auto-fill, minmax(240px, 1fr))",
        gap: "0.75rem",
      }}
    >
      {SECTIONS_BD.map((sec) => (
        <Card key={sec.title} title={sec.title}>
          <p style={{ margin: 0, fontSize: "0.8rem", color: "var(--tnx-text-muted, #94a3b8)" }}>
            {sec.emptyCopy}
          </p>
        </Card>
      ))}
    </div>
  );
}
