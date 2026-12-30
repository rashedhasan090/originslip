const cors = require("cors");
module.exports = cors({ origin: /^https:\/\/([a-z0-9-]+\.)?example\.com$/, credentials: true });
