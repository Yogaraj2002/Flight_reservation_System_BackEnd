require('dotenv').config();
const express = require('express');
const cors = require('cors');
const mysql = require('mysql2/promise');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const bodyParser = require('body-parser');
const PDFDocument = require('pdfkit');

const app = express();
app.use(cors());
app.use(bodyParser.json());

// Database connection pool
let pool;

async function initializeDatabase() {
    try {
        pool = mysql.createPool({
            host: process.env.DB_HOST || 'localhost',
            user: process.env.DB_USER || 'root',
            password: process.env.DB_PASSWORD || '',
            database: process.env.DB_NAME || 'flight_booking_system',
            waitForConnections: true,
            connectionLimit: 10,
            queueLimit: 0
        });

        console.log(" MySQL connected");
        return pool;
    } catch (error) {
        console.error('Database initialization failed:', error);
        throw error;
    }
}

const JWT_SECRET = process.env.JWT_SECRET || 'your-secret-key';

// Authentication middleware
const authenticateToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    if (!token) return res.status(401).json({ message: 'No token provided' });

    jwt.verify(token, JWT_SECRET, (err, payload) => {
        if (err) {
            if (err.name === 'TokenExpiredError') return res.status(401).json({ message: 'Token expired' });
            return res.status(403).json({ message: 'Invalid token' });
        }

        if (!payload.userId) return res.status(403).json({ message: 'Invalid token payload' });

        req.user = { userId: payload.userId };
        next();
    });
};

app.post('/api/register', async (req, res) => {
    const { firstName, lastName, username, password, phoneNumber, email } = req.body;

    if (!username || !password || !firstName || !lastName || !email || !phoneNumber) {
        return res.status(400).json({ message: 'Missing required fields' });
    }

    try {
        const hashedPassword = await bcrypt.hash(password, 10);

        await pool.query(
            'INSERT INTO users (username, password, first_name, last_name, email, phone_number) VALUES (?, ?, ?, ?, ?, ?)',
            [username, hashedPassword, firstName, lastName, email, phoneNumber]
        );

        res.status(201).json({ message: 'User registered successfully' });
    } catch (error) {
        console.error('Registration error:', error);
        if (error.code === 'ER_DUP_ENTRY') {
            res.status(400).json({ message: 'Username or email already exists' });
        } else {
            res.status(500).json({ message: 'Registration failed' });
        }
    }
});

// User Login
app.post('/api/login/user', async (req, res) => {
    const { username, password } = req.body;

    if (!username || !password) return res.status(400).json({ message: 'Missing username or password' });

    try {
        const [rows] = await pool.query('SELECT * FROM users WHERE username = ?', [username]);
        if (rows.length === 0) {
            return res.status(401).json({ message: 'Invalid credentials' });
        }

        const user = rows[0];
        const passwordMatch = await bcrypt.compare(password, user.password);

        if (!passwordMatch) return res.status(401).json({ message: 'Invalid credentials' });

        const token = jwt.sign({ userId: user.user_id }, JWT_SECRET, { expiresIn: '1h' });
        res.json({
            token,
            user: {
                userId: user.user_id,
                firstName: user.first_name,
                lastName: user.last_name,
                email: user.email
            }
        });
    } catch (error) {
        console.error('User login error:', error);
        res.status(500).json({ message: 'Server error' });
    }
});

// Get all flights
app.get('/api/flights', async (req, res) => {
    try {
        const [flights] = await pool.query(`
            SELECT
                f.flight_id,
                f.flight_number,
                f.airline,
                f.departure_airport,
                f.arrival_airport,
                f.departure_time,
                f.arrival_time,
                COALESCE(CAST(rp.base_price AS DECIMAL(10,2)), f.price) as price,
                f.available_seats
            FROM flights f
            LEFT JOIN route_pricing rp ON f.departure_airport = rp.departure_airport AND f.arrival_airport = rp.arrival_airport
            WHERE f.available_seats > 0 AND f.is_deleted = FALSE
            ORDER BY f.departure_time ASC
        `);
        res.json(flights);
    } catch (error) {
        console.error('Error fetching flights:', error);
        res.status(500).json({ message: 'Server error' });
    }
});

// Create booking
app.post('/api/bookings', authenticateToken, async (req, res) => {
    const { flightId, passengerName, passengerAge, passengerAadhar,
            passengerAddress, passengerMobile, passengerEmail,
            fromLocation, toLocation } = req.body;
    const userId = req.user.userId;
    let conn;

    if (!flightId || !passengerName || !passengerAge || !passengerAadhar || 
        !passengerAddress || !passengerMobile || !passengerEmail || 
        !fromLocation || !toLocation) {
        return res.status(400).json({ message: 'Missing required booking fields' });
    }

    try {
        conn = await pool.getConnection();
        await conn.beginTransaction();

        const [flightRows] = await conn.query(
            'SELECT * FROM flights WHERE flight_id = ? AND available_seats > 0 AND is_deleted = FALSE FOR UPDATE', 
            [flightId]
        );
        if (flightRows.length === 0) {
            await conn.rollback();
            return res.status(404).json({ message: 'Flight not found or no seats available' });
        }

        const [priceRows] = await conn.query(
            'SELECT base_price FROM route_pricing WHERE departure_airport = ? AND arrival_airport = ?',
            [fromLocation, toLocation]
        );

        if (priceRows.length === 0) {
            await conn.rollback();
            return res.status(400).json({ message: 'No pricing for this route' });
        }

        const totalPrice = priceRows[0].base_price;

        const [result] = await conn.query(
            `INSERT INTO bookings
             (user_id, flight_id, passenger_name, passenger_age, passenger_aadhar, passenger_address, 
              passenger_mobile, passenger_email, from_location, to_location, total_price)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
            [userId, flightId, passengerName, passengerAge, passengerAadhar, passengerAddress, 
             passengerMobile, passengerEmail, fromLocation, toLocation, totalPrice]
        );

        await conn.query(
            'UPDATE flights SET available_seats = available_seats - 1 WHERE flight_id = ?', 
            [flightId]
        );

        await conn.commit();

        res.status(201).json({
            message: 'Booking confirmed',
            bookingId: result.insertId
        });
    } catch (error) {
        if (conn) await conn.rollback();
        console.error('Booking error:', error);
        res.status(500).json({ message: 'Booking failed' });
    } finally {
        if (conn) conn.release();
    }
});

// Get bookings for logged-in user
app.get('/api/bookings/user', authenticateToken, async (req, res) => {
    const userId = req.user.userId;

    try {
        const [bookings] = await pool.query(
            `SELECT
                b.*,
                f.flight_number,
                f.airline,
                f.departure_time,
                f.arrival_time,
                CAST(b.total_price AS DECIMAL(10,2)) as total_price
            FROM bookings b
            JOIN flights f ON b.flight_id = f.flight_id
            WHERE b.user_id = ? AND b.is_deleted = FALSE
            ORDER BY b.booking_date DESC`,
            [userId]
        );

        res.json(bookings);
    } catch (error) {
        console.error('Error fetching bookings:', error);
        res.status(500).json({ message: 'Server error' });
    }
});

// Update booking
app.put('/api/bookings/:bookingId', authenticateToken, async (req, res) => {
    const { bookingId } = req.params;
    const { fromLocation, toLocation, passengerMobile } = req.body;
    const userId = req.user.userId;
    let conn;

    try {
        conn = await pool.getConnection();
        await conn.beginTransaction();

        const [bookingRows] = await conn.query(
            'SELECT * FROM bookings WHERE booking_id = ? AND user_id = ? AND is_deleted = FALSE FOR UPDATE',
            [bookingId, userId]
        );

        if (bookingRows.length === 0) {
            await conn.rollback();
            return res.status(404).json({ message: 'Booking not found' });
        }

        const booking = bookingRows[0];
        let newPrice = booking.total_price;
        let newFlightId = booking.flight_id;

        if (fromLocation && toLocation) {
            const [priceRows] = await conn.query(
                'SELECT base_price FROM route_pricing WHERE departure_airport = ? AND arrival_airport = ?',
                [fromLocation, toLocation]
            );

            if (priceRows.length === 0) {
                await conn.rollback();
                return res.status(400).json({ message: 'No pricing for this route' });
            }

            const [flightRows] = await conn.query(
                'SELECT flight_id FROM flights WHERE departure_airport = ? AND arrival_airport = ? AND available_seats > 0 AND is_deleted = FALSE LIMIT 1 FOR UPDATE',
                [fromLocation, toLocation]
            );

            if (flightRows.length === 0) {
                await conn.rollback();
                return res.status(400).json({ message: 'No available flights for this new route' });
            }

            newPrice = priceRows[0].base_price;
            newFlightId = flightRows[0].flight_id;

            if (newFlightId !== booking.flight_id) {
                await conn.query(
                    'UPDATE flights SET available_seats = available_seats + 1 WHERE flight_id = ?', 
                    [booking.flight_id]
                );
                await conn.query(
                    'UPDATE flights SET available_seats = available_seats - 1 WHERE flight_id = ?', 
                    [newFlightId]
                );
            }
        }

        await conn.query(
            `UPDATE bookings
             SET from_location = ?, to_location = ?, passenger_mobile = ?, 
                 total_price = ?, flight_id = ?, status = 'modified'
             WHERE booking_id = ? AND user_id = ?`,
            [fromLocation || booking.from_location, toLocation || booking.to_location, 
             passengerMobile || booking.passenger_mobile, newPrice, newFlightId, bookingId, userId]
        );

        await conn.commit();

        const [updatedBooking] = await pool.query(
            'SELECT b.*, f.flight_number, f.airline FROM bookings b JOIN flights f ON b.flight_id = f.flight_id WHERE b.booking_id = ?',
            [bookingId]
        );

        res.json({
            message: 'Booking updated',
            booking: updatedBooking[0]
        });
    } catch (error) {
        if (conn) await conn.rollback();
        console.error('Error updating booking:', error);
        res.status(500).json({ message: 'Update failed' });
    } finally {
        if (conn) conn.release();
    }
});

// Cancel booking
app.put('/api/bookings/:bookingId/cancel', authenticateToken, async (req, res) => {
    const { bookingId } = req.params;
    const userId = req.user.userId;
    let conn;

    try {
        conn = await pool.getConnection();
        await conn.beginTransaction();

        const [bookingRows] = await conn.query(
            'SELECT * FROM bookings WHERE booking_id = ? AND user_id = ? AND is_deleted = FALSE FOR UPDATE',
            [bookingId, userId]
        );

        if (bookingRows.length === 0) {
            await conn.rollback();
            return res.status(404).json({ message: 'Booking not found' });
        }

        const booking = bookingRows[0];

        if (booking.status === 'cancelled') {
            await conn.rollback();
            return res.status(400).json({ message: 'Already cancelled' });
        }

        await conn.query(
            'UPDATE bookings SET status = ? WHERE booking_id = ?',
            ['cancelled', bookingId]
        );

        await conn.query(
            'UPDATE flights SET available_seats = available_seats + 1 WHERE flight_id = ?',
            [booking.flight_id]
        );

        await conn.commit();

        res.json({ message: 'Booking cancelled' });
    } catch (error) {
        if (conn) await conn.rollback();
        console.error('Error cancelling booking:', error);
        res.status(500).json({ message: 'Cancellation failed' });
    } finally {
        if (conn) conn.release();
    }
});

// Generate PDF for booking
// Generate PDF for user booking
// Generate PDF for user booking
app.get('/api/bookings/:bookingId/pdf', authenticateToken, async (req, res) => {
    const { bookingId } = req.params;
    const userId = req.user.userId;

    try {
        const [bookingRows] = await pool.query(
            `SELECT b.*, f.flight_number, f.airline, f.departure_time, f.arrival_time,
                    u.phone_number as user_phone, u.email as user_email
             FROM bookings b
             JOIN flights f ON b.flight_id = f.flight_id
             JOIN users u ON b.user_id = u.user_id
             WHERE b.booking_id = ? AND b.user_id = ? AND b.is_deleted = FALSE`,
            [bookingId, userId]
        );

        if (bookingRows.length === 0) {
            return res.status(404).json({ message: 'Booking not found' });
        }

        const booking = bookingRows[0];
        const doc = new PDFDocument({ 
            margin: 30,
            size: 'A4',
            layout: 'portrait',
            bufferPages: true
        });

        res.setHeader('Content-Type', 'application/pdf');
        res.setHeader('Content-Disposition', `attachment; filename=booking_${bookingId}.pdf`);
        doc.pipe(res);

        // Header with logo placeholder
        doc.fillColor('#0066cc')
           .font('Helvetica-Bold')
           .fontSize(20)
           .text('Flight Booking System', 50, 30)
           .fontSize(10)
           .fillColor('#333333')
           .text('Official Booking Confirmation', 50, 55)
           .moveDown(1);

        // Booking reference and date
        doc.fontSize(10)
           .text(`Booking Reference: ${booking.booking_id}`, { align: 'right' })
           .text(`Date: ${new Date().toLocaleDateString()}`, { align: 'right' })
           .moveDown(0.5);

        // Horizontal divider
        doc.strokeColor('#0066cc')
           .lineWidth(1)
           .moveTo(50, doc.y)
           .lineTo(550, doc.y)
           .stroke()
           .moveDown(1);

        // Passenger Information Section
        doc.font('Helvetica-Bold')
           .fontSize(14)
           .fillColor('#0066cc')
           .text('Passenger Information', 50, doc.y)
           .moveDown(0.5);

        const passengerInfo = [
            { label: 'Name', value: booking.passenger_name },
            { label: 'Aadhar', value: booking.passenger_aadhar },
            { label: 'Age', value: booking.passenger_age },
            { label: 'Contact', value: booking.passenger_mobile },
            { label: 'Email', value: booking.passenger_email },
            { label: 'Address', value: booking.passenger_address }
        ];

        // Passenger info table
        let startY = doc.y;
        passengerInfo.forEach((info, i) => {
            doc.font('Helvetica-Bold').text(info.label + ':', 50, startY + (i * 20), { width: 100 });
            doc.font('Helvetica').text(info.value, 150, startY + (i * 20), { width: 400 });
        });
        doc.moveDown(2);

        // Flight Information Section
        doc.font('Helvetica-Bold')
           .fontSize(14)
           .fillColor('#0066cc')
           .text('Flight Details', 50, doc.y)
           .moveDown(0.5);

        const flightInfo = [
            { label: 'Flight Number', value: booking.flight_number },
            { label: 'Airline', value: booking.airline },
            { label: 'From', value: `${booking.from_location} (${new Date(booking.departure_time).toLocaleString()})` },
            { label: 'To', value: `${booking.to_location} (${new Date(booking.arrival_time).toLocaleString()})` },
            { label: 'Status', value: booking.status.toUpperCase(), color: booking.status === 'cancelled' ? 'red' : 'green' },
            { label: 'Total Paid', value: `₹${Number(booking.total_price).toFixed(2)}`, color: '#0066cc' }
        ];

        // Flight info table
        startY = doc.y;
        flightInfo.forEach((info, i) => {
            doc.font('Helvetica-Bold').text(info.label + ':', 50, startY + (i * 20), { width: 100 });
            doc.font('Helvetica').fillColor(info.color || '#333333')
               .text(info.value, 150, startY + (i * 20), { width: 400 });
        });
        doc.moveDown(2);

        // Enhanced Important Notes Section
        doc.font('Helvetica-Bold')
           .fontSize(12)
           .fillColor('#0066cc')
           .text('Important Notes & Instructions:', { underline: true })
           .moveDown(0.5);

        // Notes box with background
        const notesStartY = doc.y;
        doc.rect(50, notesStartY, 500, 120)
           .fillAndStroke('#f8f9fa', '#e0e0e0')
           .fillColor('#333333');

        const noteItems = [
            '• Present this receipt and valid ID (Aadhar/Passport) at check-in',
            '• Check-in opens 3 hours before departure and closes 45 minutes prior',
            '• Baggage allowance: 1 cabin bag (7kg) + 1 check-in bag (15kg)',
            '• No refund for no-shows; cancellations must be made at least 24 hours before departure',
            '• Boarding gates close 30 minutes before scheduled departure time',
            '• Dangerous goods and prohibited items are strictly forbidden'
        ];

        let currentY = notesStartY + 15;
        doc.fontSize(10);
        noteItems.forEach(item => {
            doc.fillColor('#0066cc').text('•', 55, currentY, { width: 10, align: 'left' })
               .fillColor('#333333').text(item.substring(2), 65, currentY, { width: 480 });
            currentY += 18;
        });
        doc.moveDown(3);

        // Travel Tips Section
        doc.font('Helvetica-Bold')
           .fontSize(12)
           .fillColor('#27ae60')
           .text('Travel Tips:', { underline: true })
           .moveDown(0.3);

        const tipsStartY = doc.y;
        doc.rect(50, tipsStartY, 500, 80)
           .fillAndStroke('#f0fff4', '#c8e6c9')
           .fillColor('#333333');

        const tips = [
            '✓ Arrive at least 2 hours before departure for domestic flights',
            '✓ Keep electronic devices charged for security checks',
            '✓ Download airline app for real-time updates',
            '✓ Consider travel insurance for international flights'
        ];

        currentY = tipsStartY + 15;
        doc.fontSize(10);
        tips.forEach(tip => {
            doc.fillColor('#27ae60').text('✓', 55, currentY, { width: 10, align: 'left' })
               .fillColor('#333333').text(tip.substring(2), 65, currentY, { width: 480 });
            currentY += 18;
        });
        doc.moveDown(2);

        // Footer
        doc.fontSize(8)
           .fillColor('#666666')
           .text(`For assistance, contact: support@flightbookingsystem.com | +91 9876543210`, { align: 'center' })
           .text(`Generated on ${new Date().toLocaleString()} • © ${new Date().getFullYear()} Flight Booking System`, { align: 'center' });

        doc.end();
    } catch (error) {
        console.error('PDF generation error:', error);
        if (!res.headersSent) {
            res.status(500).json({ message: 'PDF generation failed' });
        }
    }
});

// ======================
// ADMIN ROUTES
// ======================

// Admin Login
app.post('/api/login/admin', async (req, res) => {
    const { username, password } = req.body;

    if (!username || !password) return res.status(400).json({ message: 'Missing username or password' });

    try {
        const [rows] = await pool.query('SELECT * FROM admins WHERE admin_id = ?', [username]);
        if (rows.length === 0) {
            return res.status(401).json({ message: 'Invalid credentials' });
        }

        const admin = rows[0];
        const passwordMatch = await bcrypt.compare(password, admin.password);

        if (!passwordMatch) return res.status(401).json({ message: 'Invalid credentials' });

        const token = jwt.sign({ adminId: admin.admin_id }, JWT_SECRET, { expiresIn: '1h' });
        res.json({ token });
    } catch (error) {
        console.error('Admin login error:', error);
        res.status(500).json({ message: 'Server error' });
    }
});

// Get all customers
app.get('/api/admin/customers', async (req, res) => {
    try {
        const [customers] = await pool.query(
            'SELECT user_id, username, email FROM users WHERE is_deleted = FALSE'
        );
        res.json(customers);
    } catch (err) {
        console.error('Error fetching customers:', err);
        res.status(500).json({ error: 'Failed to fetch customers' });
    }
});

// Get customer bookings
app.get('/api/admin/customers/:userId/bookings', async (req, res) => {
    try {
        const [bookings] = await pool.query(`
            SELECT 
                b.booking_id, 
                b.user_id,
                b.passenger_name,
                b.from_location,
                b.to_location,
                b.booking_date,
                b.total_price,
                b.status,
                f.flight_number,
                f.airline,
                u.username
            FROM bookings b
            JOIN flights f ON b.flight_id = f.flight_id
            JOIN users u ON b.user_id = u.user_id
            WHERE b.user_id = ? AND b.is_deleted = FALSE
            ORDER BY b.booking_date DESC
        `, [req.params.userId]);
        res.json(bookings);
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Database error' });
    }
});

// Get all bookings
app.get('/api/admin/bookings', async (req, res) => {
    try {
        const [bookings] = await pool.query(`
            SELECT 
                b.booking_id, 
                b.user_id,
                b.passenger_name,
                b.from_location,
                b.to_location,
                b.booking_date,
                b.total_price,
                b.status,
                f.flight_number,
                f.airline,
                u.username
            FROM bookings b
            JOIN flights f ON b.flight_id = f.flight_id
            JOIN users u ON b.user_id = u.user_id
            WHERE b.is_deleted = FALSE
            ORDER BY b.booking_date DESC
        `);
        res.json(bookings);
    } catch (err) {
        console.error('Error fetching all bookings:', err);
        res.status(500).json({ error: 'Failed to fetch bookings' });
    }
});

// Cancel booking (admin)
app.put('/api/admin/bookings/:bookingId/cancel', async (req, res) => {
    try {
        await pool.query(
            'UPDATE bookings SET status = "cancelled" WHERE booking_id = ? AND is_deleted = FALSE',
            [req.params.bookingId]
        );
        res.json({ message: 'Booking cancelled successfully' });
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Database error' });
    }
});

// Get all flights
app.get('/api/admin/flights', async (req, res) => {
    try {
        const [flights] = await pool.query(
            'SELECT * FROM flights WHERE is_deleted = FALSE ORDER BY departure_time'
        );
        res.json(flights);
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Database error' });
    }
});

// Add flight
app.post('/api/admin/flights', async (req, res) => {
    const { flightNumber, airline, departureAirport, arrivalAirport, 
            departureTime, arrivalTime, price, availableSeats } = req.body;
    
    try {
        await pool.query(
            `INSERT INTO flights 
             (flight_number, airline, departure_airport, arrival_airport, 
              departure_time, arrival_time, price, available_seats)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
            [flightNumber, airline, departureAirport, arrivalAirport, 
             departureTime, arrivalTime, price, availableSeats]
        );
        res.json({ message: 'Flight added successfully' });
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Database error' });
    }
});

// Delete flight
app.delete('/api/admin/flights/:flightId', async (req, res) => {
    try {
        await pool.query(
            'UPDATE flights SET is_deleted = TRUE WHERE flight_id = ?',
            [req.params.flightId]
        );
        res.json({ message: 'Flight deleted successfully' });
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Database error' });
    }
});

// Generate PDF for booking (admin)
// Generate PDF for admin booking view
// Generate PDF for admin booking view
app.get('/api/admin/bookings/:bookingId/pdf', async (req, res) => {
    const { bookingId } = req.params;

    try {
        const [bookingRows] = await pool.query(
            `SELECT b.*, f.flight_number, f.airline, f.departure_time, f.arrival_time,
                    u.username, u.phone_number as user_phone, u.email as user_email
             FROM bookings b
             JOIN flights f ON b.flight_id = f.flight_id
             JOIN users u ON b.user_id = u.user_id
             WHERE b.booking_id = ? AND b.is_deleted = FALSE`,
            [bookingId]
        );

        if (bookingRows.length === 0) {
            return res.status(404).json({ message: 'Booking not found' });
        }

        const booking = bookingRows[0];
        const doc = new PDFDocument({ 
            margin: 30,
            size: 'A4',
            layout: 'portrait',
            bufferPages: true
        });

        res.setHeader('Content-Type', 'application/pdf');
        res.setHeader('Content-Disposition', `attachment; filename=admin_booking_${bookingId}.pdf`);
        doc.pipe(res);

        // ==============================================
        // PAGE 1: BOOKING DETAILS
        // ==============================================
        
        // Header
        doc.fillColor('#d35400')
           .font('Helvetica-Bold')
           .fontSize(20)
           .text('FLIGHT BOOKING ADMINISTRATION', 50, 50, { align: 'center' })
           .fontSize(10)
           .fillColor('#666')
           .text(`Booking ID: ${booking.booking_id} | Generated on ${new Date().toLocaleString()}`, { align: 'center' })
           .moveDown(1);

        // Divider
        doc.strokeColor('#d35400')
           .lineWidth(1)
           .moveTo(50, doc.y)
           .lineTo(550, doc.y)
           .stroke()
           .moveDown(1);

        // Passenger Section
        doc.font('Helvetica-Bold')
           .fontSize(16)
           .fillColor('#d35400')
           .text('PASSENGER DETAILS', 50, doc.y)
           .moveDown(0.5);

        const passengerDetails = [
            { label: 'Name', value: booking.passenger_name },
            { label: 'Aadhar Number', value: booking.passenger_aadhar },
            { label: 'Age', value: booking.passenger_age },
            { label: 'Contact', value: booking.passenger_mobile },
            { label: 'Email', value: booking.passenger_email },
            { label: 'Address', value: booking.passenger_address },
            { label: 'Special Needs', value: booking.special_requests || 'None' }
        ];

        let y = doc.y;
        passengerDetails.forEach(detail => {
            doc.font('Helvetica-Bold')
               .fillColor('#333')
               .text(`${detail.label}:`, 50, y);
            doc.font('Helvetica')
               .text(detail.value, 200, y);
            y += 20;
        });
        doc.moveDown(1);

        // Flight Section
        doc.font('Helvetica-Bold')
           .fontSize(16)
           .fillColor('#d35400')
           .text('FLIGHT DETAILS', 50, doc.y)
           .moveDown(0.5);

        const duration = calculateDuration(booking.departure_time, booking.arrival_time);
        const flightDetails = [
            { label: 'Flight Number', value: booking.flight_number },
            { label: 'Airline', value: booking.airline },
            { label: 'Route', value: `${booking.from_location} → ${booking.to_location}` },
            { label: 'Departure', value: `${new Date(booking.departure_time).toLocaleString()} (${booking.from_location})` },
            { label: 'Arrival', value: `${new Date(booking.arrival_time).toLocaleString()} (${booking.to_location})` },
            { label: 'Duration', value: duration },
            { label: 'Seat', value: booking.seat_number || 'To be assigned' },
            { label: 'Status', value: booking.status.toUpperCase(), color: booking.status === 'cancelled' ? 'red' : 'green' }
        ];

        y = doc.y;
        flightDetails.forEach(detail => {
            doc.font('Helvetica-Bold')
               .fillColor('#333')
               .text(`${detail.label}:`, 50, y);
            doc.font('Helvetica')
               .fillColor(detail.color || '#333')
               .text(detail.value, 200, y);
            y += 20;
        });
        doc.moveDown(1);

        // Payment Section
        doc.font('Helvetica-Bold')
           .fontSize(16)
           .fillColor('#d35400')
           .text('PAYMENT INFORMATION', 50, doc.y)
           .moveDown(0.5);

        const paymentDetails = [
            { label: 'Total Amount', value: `₹${Number(booking.total_price).toFixed(2)}` },
            { label: 'Payment Method', value: booking.payment_method || 'Hand cash' },
            { label: 'Payment Status', value: booking.payment_status || 'Confirmed' },
            { label: 'Booking Date', value: new Date(booking.booking_date).toLocaleString() },
            { label: 'Last Modified', value: new Date(booking.last_modified).toLocaleString() || 'N/A' }
        ];

        y = doc.y;
        paymentDetails.forEach(detail => {
            doc.font('Helvetica-Bold')
               .fillColor('#333')
               .text(`${detail.label}:`, 50, y);
            doc.font('Helvetica')
               .text(detail.value, 200, y);
            y += 20;
        });

        // Page Footer
        doc.moveDown(2);
        doc.font('Helvetica-Oblique')
           .fontSize(10)
           .fillColor('#666')
           .text('→ Continued on next page with emergency protocols →', { align: 'center' });

        doc.addPage();

        // Emergency Protocols Header
        doc.fillColor('#c0392b')
           .font('Helvetica-Bold')
           .fontSize(20)
           .text('EMERGENCY PROTOCOLS', 50, 50, { align: 'center' })
           .fontSize(10)
           .fillColor('#ff0000')
           .text('FOR ADMINISTRATIVE USE ONLY - CONFIDENTIAL', { align: 'center' })
           .moveDown(1);

        // Warning Box
        doc.rect(50, doc.y, 500, 40)
           .fillAndStroke('#ffebee', '#e74c3c')
           .fillColor('#c0392b');
        doc.font('Helvetica-Bold')
           .fontSize(12)
           .text('IMMEDIATE ACTION REQUIRED IN THESE SCENARIOS:', 60, doc.y + 15)
           .moveDown(2);

        // Emergency Protocols
        const protocols = [
            {
                title: '1. MEDICAL EMERGENCY',
                steps: [
                    '• Isolate passenger and assess situation immediately',
                    '• Call airport medical team: +91 9876543210 (24/7)',
                    '• Notify supervisor and document incident details',
                    '• First aid kit location: Behind check-in counter 3',
                    '• Defibrillator location: Near Gate 5'
                ],
                color: '#c0392b'
            },
            {
                title: '2. SECURITY THREAT',
                steps: [
                    '• Activate silent alarm (Button under check-in desks)',
                    '• Notify CISF on emergency line: +91 9876543211',
                    '• Follow "RED PROTOCOL" for threat containment',
                    '• Evacuate area if directed by security personnel',
                    '• Do NOT attempt to physically restrain suspect'
                ],
                color: '#8e44ad'
            },
            {
                title: '3. SYSTEM OUTAGE',
                steps: [
                    '• Switch to offline backup forms (Stock #FBS-2023 in locker)',
                    '• Notify IT department: +91 9876543212',
                    '• Process manual boarding passes (Stamp pad in drawer)',
                    '• Document all transactions for later system entry',
                    '• Post notices informing passengers of delays'
                ],
                color: '#2980b9'
            },
            {
                title: '4. PASSENGER DISTURBANCE',
                steps: [
                    '• Attempt calm verbal de-escalation first',
                    '• Designate staff member to record incident',
                    '• Contact supervisor before any intervention',
                    '• If unsafe, call security: +91 9876543213',
                    '• Private room available: Room 12B'
                ],
                color: '#16a085'
            }
        ];

        protocols.forEach(protocol => {
            // Protocol Title
            doc.font('Helvetica-Bold')
               .fontSize(14)
               .fillColor(protocol.color)
               .text(protocol.title, 50, doc.y)
               .moveDown(0.3);

            // Protocol Steps
            protocol.steps.forEach(step => {
                doc.font('Helvetica')
                   .fontSize(10)
                   .fillColor('#333')
                   .text(step, 60, doc.y, { width: 480 });
                doc.moveDown(0.3);
            });
            
            doc.moveDown(0.8);
            
            // Add divider if space remains
            if (doc.y < 700) {
                doc.strokeColor('#ecf0f1')
                   .lineWidth(1)
                   .moveTo(50, doc.y)
                   .lineTo(550, doc.y)
                   .stroke()
                   .moveDown(0.8);
            }
        });

        // Footer
        doc.fontSize(8)
           .fillColor('#666')
           .text(`Emergency contacts list | Version 2.4 | Valid until Dec 2025`, { align: 'center' })
           .text(`Generated by ADMIN on ${new Date().toLocaleString()} | Page 2 of 2`, { align: 'center' });

        doc.end();

    } catch (error) {
        console.error('PDF generation error:', error);
        if (!res.headersSent) {
            res.status(500).json({ message: 'PDF generation failed' });
        }
    }
});
function calculateDuration(departure, arrival) {
    const dep = new Date(departure);
    const arr = new Date(arrival);
    const diff = Math.abs(arr - dep);
    const hours = Math.floor(diff / (1000 * 60 * 60));
    const minutes = Math.floor((diff % (1000 * 60 * 60)) / (1000 * 60));
    return `${hours}h ${minutes}m`;
}


// Start server
initializeDatabase().then(() => {
    const PORT = process.env.PORT || 5000;
    app.listen(PORT, () => {
        console.log(`Server running on port ${PORT}`);
    });
}).catch(err => {
    console.error('Failed to start server:', err);
    process.exit(1);
});