import express, { Express, Request, Response } from "express";

const app: Express = express();
const PORT = process.env.PORT || 3001;

app.use(express.json());

interface HealthResponse {
  status: string;
  timestamp: string;
  pendingBatches: number;
}

app.get("/health", (_req: Request, res: Response<HealthResponse>) => {
  res.json({
    status: "ok",
    timestamp: new Date().toISOString(),
    pendingBatches: 0,
  });
});

export function startServer(): void {
  app.listen(PORT, () => {
    console.log(`YieldCash relayer running on port ${PORT}`);
  });
}

export { app };
