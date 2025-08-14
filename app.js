const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const validator = require('validator');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'your-secret-key';

// Database connection
const db = new sqlite3.Database('./alex_chess_db.db', (err) => {
  if (err) {
    console.error('Error opening database:', err.message);
  } else {
    console.log('Connected to SQLite database.');
  }
});

// Middleware
app.use(helmet());
app.use(cors({
  origin: process.env.FRONTEND_URL || 'http://localhost:3000',
  credentials: true
}));
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true, limit: '10mb' }));
app.use('/uploads', express.static('uploads'));

// Rate limiting
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100, // limit each IP to 100 requests per windowMs
  message: 'Too many requests from this IP, please try again later.'
});
app.use(limiter);

// Stricter rate limiting for registration
const registrationLimiter = rateLimit({
  windowMs: 60 * 60 * 1000, // 1 hour
  max: 5, // limit each IP to 5 registration attempts per hour
  message: 'Too many registration attempts, please try again later.'
});

// File upload configuration
const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    const uploadDir = 'uploads/';
    if (!fs.existsSync(uploadDir)) {
      fs.mkdirSync(uploadDir, { recursive: true });
    }
    cb(null, uploadDir);
  },
  filename: (req, file, cb) => {
    const uniqueSuffix = Date.now() + '-' + Math.round(Math.random() * 1E9);
    cb(null, file.fieldname + '-' + uniqueSuffix + path.extname(file.originalname));
  }
});

const upload = multer({
  storage: storage,
  limits: { fileSize: 5 * 1024 * 1024 }, // 5MB limit
  fileFilter: (req, file, cb) => {
    const allowedTypes = /jpeg|jpg|png|gif|mp4|mov|avi/;
    const extname = allowedTypes.test(path.extname(file.originalname).toLowerCase());
    const mimetype = allowedTypes.test(file.mimetype);
    
    if (mimetype && extname) {
      return cb(null, true);
    } else {
      cb(new Error('Only images and videos are allowed'));
    }
  }
});

// Utility functions
const validateEmail = (email) => validator.isEmail(email);
const validatePhone = (phone) => validator.isMobilePhone(phone, 'any');

// Authentication middleware
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) {
    return res.status(401).json({ error: 'Access token required' });
  }

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) {
      return res.status(403).json({ error: 'Invalid or expired token' });
    }
    req.user = user;
    next();
  });
};

// Admin middleware (for protected routes)
const requireAdmin = (req, res, next) => {
  if (!req.user || !req.user.isAdmin) {
    return res.status(403).json({ error: 'Admin access required' });
  }
  next();
};

// Error handling middleware
const errorHandler = (err, req, res, next) => {
  console.error(err.stack);
  
  if (err.code === 'SQLITE_CONSTRAINT_UNIQUE') {
    return res.status(409).json({ error: 'Resource already exists' });
  }
  
  if (err.message.includes('FOREIGN KEY')) {
    return res.status(400).json({ error: 'Invalid reference data' });
  }
  
  res.status(500).json({ error: 'Internal server error' });
};

// Database helper functions
const runQuery = (sql, params = []) => {
  return new Promise((resolve, reject) => {
    db.run(sql, params, function(err) {
      if (err) reject(err);
      else resolve({ id: this.lastID, changes: this.changes });
    });
  });
};

const getQuery = (sql, params = []) => {
  return new Promise((resolve, reject) => {
    db.get(sql, params, (err, row) => {
      if (err) reject(err);
      else resolve(row);
    });
  });
};

const allQuery = (sql, params = []) => {
  return new Promise((resolve, reject) => {
    db.all(sql, params, (err, rows) => {
      if (err) reject(err);
      else resolve(rows);
    });
  });
};

// ROUTES

// Health check
app.get('/health', (req, res) => {
  res.json({ status: 'OK', timestamp: new Date().toISOString() });
});

// // ============= USER ROUTES =============

// Register user
app.post('/api/users/register', registrationLimiter, async (req, res) => {
  try {
    const {
      first_name, last_name, email, phone, date_of_birth, gender,
      address, city, province, postal_code, password
    } = req.body;

    // Validation
    if (!first_name || !last_name || !email) {
      return res.status(400).json({ error: 'First name, last name, and email are required' });
    }

    if (!validateEmail(email)) {
      return res.status(400).json({ error: 'Invalid email format' });
    }

    if (phone && !validatePhone(phone)) {
      return res.status(400).json({ error: 'Invalid phone number format' });
    }

    const hashedPassword = password ? await bcrypt.hash(password, 10) : null;

    const result = await runQuery(`
      INSERT INTO users (first_name, last_name, email, phone, date_of_birth, gender, address, city, province, postal_code)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `, [first_name, last_name, email, phone, date_of_birth, gender, address, city, province, postal_code]);

    res.status(201).json({
      message: 'User registered successfully',
      userId: result.id
    });
  } catch (error) {
    next(error);
  }
});

// Get user profile
app.get('/api/users/:id', authenticateToken, async (req, res, next) => {
  try {
    const user = await getQuery('SELECT * FROM users WHERE id = ?', [req.params.id]);
    
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    // Remove sensitive information
    delete user.password;
    res.json(user);
  } catch (error) {
    next(error);
  }
});

// Update user profile
app.put('/api/users/:id', authenticateToken, async (req, res, next) => {
  try {
    const { first_name, last_name, phone, address, city, province, postal_code } = req.body;

    await runQuery(`
      UPDATE users SET 
        first_name = ?, last_name = ?, phone = ?, address = ?, 
        city = ?, province = ?, postal_code = ?, updated_at = CURRENT_TIMESTAMP
      WHERE id = ?
    `, [first_name, last_name, phone, address, city, province, postal_code, req.params.id]);

    res.json({ message: 'Profile updated successfully' });
  } catch (error) {
    next(error);
  }
});

// ============= EVENT ROUTES =============

// Get all events
app.get('/api/events', async (req, res, next) => {
  try {
    const events = await allQuery(`
      SELECT e.*, 
        COUNT(r.id) as registered_participants,
        (SELECT COUNT(*) FROM age_categories WHERE event_id = e.id) as age_categories_count
      FROM events e
      LEFT JOIN registrations r ON e.id = r.event_id AND r.status = 'registered'
      GROUP BY e.id
      ORDER BY e.start_date DESC
    `);
    
    res.json(events);
  } catch (error) {
    next(error);
  }
});

// Get single event with details
app.get('/api/events/:id', async (req, res, next) => {
  try {
    const event = await getQuery('SELECT * FROM events WHERE id = ?', [req.params.id]);
    
    if (!event) {
      return res.status(404).json({ error: 'Event not found' });
    }

    // Get age categories
    const ageCategories = await allQuery('SELECT * FROM age_categories WHERE event_id = ? ORDER BY min_age', [req.params.id]);
    
    // Get prizes
    const prizes = await allQuery(`
      SELECT p.*, ac.category_name 
      FROM prizes p 
      JOIN age_categories ac ON p.age_category_id = ac.id 
      WHERE p.event_id = ? 
      ORDER BY ac.min_age, p.position
    `, [req.params.id]);

    // Get schedule
    const schedule = await allQuery('SELECT * FROM event_schedule WHERE event_id = ? ORDER BY start_time', [req.params.id]);

    // Get registration count
    const registrationCount = await getQuery('SELECT COUNT(*) as count FROM registrations WHERE event_id = ? AND status = "registered"', [req.params.id]);

    event.age_categories = ageCategories;
    event.prizes = prizes;
    event.schedule = schedule;
    event.registered_participants = registrationCount.count;

    res.json(event);
  } catch (error) {
    next(error);
  }
});

// Create new event (Admin only)
app.post('/api/events', authenticateToken, requireAdmin, async (req, res, next) => {
  try {
    const {
      name, description, start_date, end_date, venue_name, venue_address,
      registration_open_date, registration_close_date, max_participants, entry_fee
    } = req.body;

    if (!name || !start_date || !end_date) {
      return res.status(400).json({ error: 'Name, start date, and end date are required' });
    }

    const result = await runQuery(`
      INSERT INTO events (name, description, start_date, end_date, venue_name, venue_address, 
                         registration_open_date, registration_close_date, max_participants, entry_fee)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `, [name, description, start_date, end_date, venue_name, venue_address, 
        registration_open_date, registration_close_date, max_participants, entry_fee]);

    res.status(201).json({ message: 'Event created successfully', eventId: result.id });
  } catch (error) {
    next(error);
  }
});

// ============= REGISTRATION ROUTES =============

// Register for event
app.post('/api/registrations', registrationLimiter, async (req, res, next) => {
  try {
    const {
      user_id, event_id, age_category_id, chess_rating, chess_experience,
      emergency_contact_name, emergency_contact_phone, special_requirements
    } = req.body;

    // Validation
    if (!user_id || !event_id || !age_category_id) {
      return res.status(400).json({ error: 'User ID, event ID, and age category are required' });
    }

    // Check if user already registered
    const existingRegistration = await getQuery(
      'SELECT id FROM registrations WHERE user_id = ? AND event_id = ?',
      [user_id, event_id]
    );

    if (existingRegistration) {
      return res.status(409).json({ error: 'User already registered for this event' });
    }

    // Check event capacity
    const event = await getQuery('SELECT max_participants FROM events WHERE id = ?', [event_id]);
    const currentRegistrations = await getQuery(
      'SELECT COUNT(*) as count FROM registrations WHERE event_id = ? AND status = "registered"',
      [event_id]
    );

    if (event.max_participants && currentRegistrations.count >= event.max_participants) {
      return res.status(400).json({ error: 'Event is full' });
    }

    const result = await runQuery(`
      INSERT INTO registrations (user_id, event_id, age_category_id, chess_rating, chess_experience,
                               emergency_contact_name, emergency_contact_phone, special_requirements)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `, [user_id, event_id, age_category_id, chess_rating, chess_experience,
        emergency_contact_name, emergency_contact_phone, special_requirements]);

    res.status(201).json({
      message: 'Registration successful',
      registrationId: result.id
    });
  } catch (error) {
    next(error);
  }
});

// Get user's registrations
app.get('/api/users/:userId/registrations', authenticateToken, async (req, res, next) => {
  try {
    const registrations = await allQuery(`
      SELECT r.*, e.name as event_name, e.start_date, e.end_date, e.venue_name,
             ac.category_name
      FROM registrations r
      JOIN events e ON r.event_id = e.id
      JOIN age_categories ac ON r.age_category_id = ac.id
      WHERE r.user_id = ?
      ORDER BY r.registration_date DESC
    `, [req.params.userId]);

    res.json(registrations);
  } catch (error) {
    next(error);
  }
});

// Get event registrations (Admin only)
app.get('/api/events/:eventId/registrations', authenticateToken, requireAdmin, async (req, res, next) => {
  try {
    const registrations = await allQuery(`
      SELECT r.*, u.first_name, u.last_name, u.email, u.phone, u.date_of_birth,
             ac.category_name
      FROM registrations r
      JOIN users u ON r.user_id = u.id
      JOIN age_categories ac ON r.age_category_id = ac.id
      WHERE r.event_id = ?
      ORDER BY r.registration_date DESC
    `, [req.params.eventId]);

    res.json(registrations);
  } catch (error) {
    next(error);
  }
});

// ============= BOARD MEMBERS ROUTES =============

// Get board members
app.get('/api/board-members', async (req, res, next) => {
  try {
    const boardType = req.query.type; // 'advisory' or 'directors'
    
    let query = 'SELECT * FROM board_members WHERE is_active = 1';
    let params = [];
    
    if (boardType) {
      query += ' AND board_type = ?';
      params.push(boardType);
    }
    
    query += ' ORDER BY display_order, last_name';
    
    const members = await allQuery(query, params);
    res.json(members);
  } catch (error) {
    next(error);
  }
});

// Add board member (Admin only)
app.post('/api/board-members', authenticateToken, requireAdmin, async (req, res, next) => {
  try {
    const {
      first_name, last_name, position, board_type, bio, photo_url, email, linkedin_url, display_order
    } = req.body;

    if (!first_name || !last_name || !position || !board_type) {
      return res.status(400).json({ error: 'Required fields missing' });
    }

    const result = await runQuery(`
      INSERT INTO board_members (first_name, last_name, position, board_type, bio, photo_url, email, linkedin_url, display_order)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `, [first_name, last_name, position, board_type, bio, photo_url, email, linkedin_url, display_order || 0]);

    res.status(201).json({ message: 'Board member added successfully', id: result.id });
  } catch (error) {
    next(error);
  }
});

// ============= SPONSORS ROUTES =============

// Get sponsors/partners
app.get('/api/sponsors', async (req, res, next) => {
  try {
    const type = req.query.type; // 'sponsor' or 'partner'
    
    let query = 'SELECT * FROM sponsors WHERE is_active = 1';
    let params = [];
    
    if (type) {
      query += ' AND type = ?';
      params.push(type);
    }
    
    query += ' ORDER BY display_order, tier, name';
    
    const sponsors = await allQuery(query, params);
    res.json(sponsors);
  } catch (error) {
    next(error);
  }
});

// Add sponsor (Admin only)
app.post('/api/sponsors', authenticateToken, requireAdmin, async (req, res, next) => {
  try {
    const {
      name, type, tier, logo_url, website_url, description,
      contact_person, contact_email, contact_phone, sponsorship_amount,
      start_date, end_date, display_order
    } = req.body;

    if (!name || !type) {
      return res.status(400).json({ error: 'Name and type are required' });
    }

    const result = await runQuery(`
      INSERT INTO sponsors (name, type, tier, logo_url, website_url, description,
                           contact_person, contact_email, contact_phone, sponsorship_amount,
                           start_date, end_date, display_order)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `, [name, type, tier, logo_url, website_url, description,
        contact_person, contact_email, contact_phone, sponsorship_amount,
        start_date, end_date, display_order || 0]);

    res.status(201).json({ message: 'Sponsor added successfully', id: result.id });
  } catch (error) {
    next(error);
  }
});

// ============= MEDIA ROUTES =============

// Get media/gallery
app.get('/api/media', async (req, res, next) => {
  try {
    const mediaType = req.query.type; // 'photo' or 'video'
    const eventId = req.query.event_id;
    const featured = req.query.featured;
    
    let query = 'SELECT * FROM media WHERE 1=1';
    let params = [];
    
    if (mediaType) {
      query += ' AND media_type = ?';
      params.push(mediaType);
    }
    
    if (eventId) {
      query += ' AND event_id = ?';
      params.push(eventId);
    }
    
    if (featured) {
      query += ' AND is_featured = 1';
    }
    
    query += ' ORDER BY display_order, upload_date DESC';
    
    const media = await allQuery(query, params);
    res.json(media);
  } catch (error) {
    next(error);
  }
});

// Upload media (Admin only)
app.post('/api/media/upload', authenticateToken, requireAdmin, upload.single('file'), async (req, res, next) => {
  try {
    if (!req.file) {
      return res.status(400).json({ error: 'No file uploaded' });
    }

    const { title, description, event_id, is_featured } = req.body;
    const file_url = `/uploads/${req.file.filename}`;
    const media_type = req.file.mimetype.startsWith('image/') ? 'photo' : 'video';

    const result = await runQuery(`
      INSERT INTO media (title, description, media_type, file_url, event_id, is_featured)
      VALUES (?, ?, ?, ?, ?, ?)
    `, [title, description, media_type, file_url, event_id || null, is_featured || false]);

    res.status(201).json({
      message: 'Media uploaded successfully',
      id: result.id,
      file_url: file_url
    });
  } catch (error) {
    next(error);
  }
});

// ============= NEWS ROUTES =============

// Get news articles
app.get('/api/news', async (req, res, next) => {
  try {
    const featured = req.query.featured;
    const limit = parseInt(req.query.limit) || 10;
    const offset = parseInt(req.query.offset) || 0;
    
    let query = 'SELECT * FROM news WHERE is_published = 1';
    let params = [];
    
    if (featured) {
      query += ' AND is_featured = 1';
    }
    
    query += ' ORDER BY publish_date DESC LIMIT ? OFFSET ?';
    params.push(limit, offset);
    
    const news = await allQuery(query, params);
    res.json(news);
  } catch (error) {
    next(error);
  }
});

// Get single news article
app.get('/api/news/:id', async (req, res, next) => {
  try {
    const article = await getQuery('SELECT * FROM news WHERE id = ? AND is_published = 1', [req.params.id]);
    
    if (!article) {
      return res.status(404).json({ error: 'Article not found' });
    }

    res.json(article);
  } catch (error) {
    next(error);
  }
});

// Create news article (Admin only)
app.post('/api/news', authenticateToken, requireAdmin, async (req, res, next) => {
  try {
    const {
      title, content, summary, featured_image_url, author, event_id, is_featured
    } = req.body;

    if (!title || !content) {
      return res.status(400).json({ error: 'Title and content are required' });
    }

    const result = await runQuery(`
      INSERT INTO news (title, content, summary, featured_image_url, author, event_id, is_featured, is_published)
      VALUES (?, ?, ?, ?, ?, ?, ?, 1)
    `, [title, content, summary, featured_image_url, author, event_id || null, is_featured || false]);

    res.status(201).json({ message: 'News article created successfully', id: result.id });
  } catch (error) {
    next(error);
  }
});

// ============= CONTACT ROUTES =============

// Submit contact message
app.post('/api/contact', registrationLimiter, async (req, res, next) => {
  try {
    const { name, email, phone, subject, message, message_type } = req.body;

    if (!name || !email || !message) {
      return res.status(400).json({ error: 'Name, email, and message are required' });
    }

    if (!validateEmail(email)) {
      return res.status(400).json({ error: 'Invalid email format' });
    }

    await runQuery(`
      INSERT INTO contact_messages (name, email, phone, subject, message, message_type)
      VALUES (?, ?, ?, ?, ?, ?)
    `, [name, email, phone, subject, message, message_type || 'general']);

    res.status(201).json({ message: 'Message sent successfully' });
  } catch (error) {
    next(error);
  }
});

// Get contact messages (Admin only)
app.get('/api/contact/messages', authenticateToken, requireAdmin, async (req, res, next) => {
  try {
    const messages = await allQuery(
      'SELECT * FROM contact_messages ORDER BY created_at DESC'
    );
    res.json(messages);
  } catch (error) {
    next(error);
  }
});

// ============= EMAIL SUBSCRIPTION ROUTES =============

// Subscribe to newsletter
app.post('/api/subscribe', async (req, res, next) => {
  try {
    const { email, first_name, last_name } = req.body;

    if (!email || !validateEmail(email)) {
      return res.status(400).json({ error: 'Valid email is required' });
    }

    const unsubscribeToken = jwt.sign({ email }, JWT_SECRET);

    await runQuery(`
      INSERT INTO email_subscriptions (email, first_name, last_name, unsubscribe_token)
      VALUES (?, ?, ?, ?)
      ON CONFLICT(email) DO UPDATE SET is_active = 1
    `, [email, first_name, last_name, unsubscribeToken]);

    res.status(201).json({ message: 'Subscribed successfully' });
  } catch (error) {
    next(error);
  }
});

// Unsubscribe from newsletter
app.post('/api/unsubscribe/:token', async (req, res, next) => {
  try {
    const { token } = req.params;
    
    await runQuery(
      'UPDATE email_subscriptions SET is_active = 0 WHERE unsubscribe_token = ?',
      [token]
    );

    res.json({ message: 'Unsubscribed successfully' });
  } catch (error) {
    next(error);
  }
});

// Error handling middleware
app.use(errorHandler);

// Start server
app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});

module.exports = app; 