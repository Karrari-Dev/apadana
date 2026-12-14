export function UiModeBootstrap() {
  const mode = process.env.APADANA_UI_MODE === "subscription" ? "subscription" : "admin";
  const assignment =
    mode === "subscription"
      ? `window.__UI_MODE="subscription";`
      : `window.__UI_MODE="admin";window.__APADANA_UI_MODE="admin";`;
  return (
    <script
      dangerouslySetInnerHTML={{
        __html: assignment,
      }}
    />
  );
}
