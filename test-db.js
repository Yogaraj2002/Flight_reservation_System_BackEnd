const db = require('./db');

db.query('SELECT 1', (err, results) => {
  if (err) {
    console.error('❌ Database connection failed:', err);
  } else {
    console.log('✅ Database connected successfully.');
  }
});
