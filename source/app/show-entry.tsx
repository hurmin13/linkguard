import "./globals.css";
import "./operations.css";
import "./migration.css";
import "./software.css";
import "./backups.css";
import "./capture.css";
import { createRoot } from "react-dom/client";
import Console from "./console";
import * as engine from "@/lib/presentation";

const el=document.getElementById("show-app");
if (el) createRoot(el).render(<Console show={engine}/>);
