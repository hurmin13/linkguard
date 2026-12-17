import {copyFileSync,constants} from "node:fs";
const source = new URL("../.openai/hosting.example.json", import.meta.url);
const target = new URL("../.openai/hosting.json", import.meta.url);
try { copyFileSync(source,target,constants.COPYFILE_EXCL); }
catch (e) { if (e.code !== "EEXIST") throw e; }
