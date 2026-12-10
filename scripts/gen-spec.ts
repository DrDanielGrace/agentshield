import { writeFileSync } from "node:fs";
import { shieldLibrary } from "../src/lib/openui.js";

const spec = {
  ...shieldLibrary.toSpec(),
  schema: shieldLibrary.toJSONSchema(),
};
writeFileSync("src/lib/openui.spec.json", JSON.stringify(spec, null, 2));
console.log("wrote src/lib/openui.spec.json");
console.log(JSON.stringify(shieldLibrary.toSpec().components, null, 2).slice(0, 4000));
