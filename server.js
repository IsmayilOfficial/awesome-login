import { createApp } from './src/app.js';
import { config } from './src/config/env.js';

const app = createApp();

app.listen(config.port, '0.0.0.0', () => {
  console.log(`NEXUS AUTH running at http://0.0.0.0:${config.port}`);
});
