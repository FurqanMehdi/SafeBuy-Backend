// SafeBuy IMEI Check - Backend Server
// Node.js + Express + MongoDB

const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const mongoSanitize = require('express-mongo-sanitize');
const xss = require('xss-clean');
const multer = require('multer');
const path = require('path');
const axios = require('axios');
require('dotenv').config();

const app = express();

// ============================================
// MIDDLEWARE
// ============================================

// Security middleware
app.use(helmet());
app.use(cors({
    origin: process.env.FRONTEND_URL || 'http://localhost:3000',
    credentials: true
}));

// Body parser
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true, limit: '10mb' }));

// Data sanitization against NoSQL injection
app.use(mongoSanitize());

// Data sanitization against XSS
app.use(xss());

// Rate limiting
const limiter = rateLimit({
    windowMs: 60 * 1000, // 1 minute
    max: 10, // 10 requests per minute
    message: 'Too many requests from this IP, please try again later.'
});

app.use('/api/', limiter);

// File upload configuration
const storage = multer.diskStorage({
    destination: (req, file, cb) => {
        cb(null, 'uploads/');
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
        const allowedTypes = /jpeg|jpg|png|pdf/;
        const extname = allowedTypes.test(path.extname(file.originalname).toLowerCase());
        const mimetype = allowedTypes.test(file.mimetype);
        
        if (mimetype && extname) {
            return cb(null, true);
        } else {
            cb(new Error('Only images and PDFs are allowed'));
        }
    }
});

// ============================================
// DATABASE CONNECTION
// ============================================

mongoose.connect(process.env.MONGODB_URI || 'mongodb://localhost:27017/safebuy-imei', {
    useNewUrlParser: true,
    useUnifiedTopology: true
})
.then(() => console.log('MongoDB connected successfully'))
.catch(err => console.error('MongoDB connection error:', err));

// ============================================
// DATABASE MODELS
// ============================================

// IMEI Report Schema
const reportSchema = new mongoose.Schema({
    imei: {
        type: String,
        required: true,
        unique: true,
        trim: true,
        match: /^[0-9]{15}$/
    },
    brand: {
        type: String,
        required: true,
        trim: true
    },
    model: {
        type: String,
        required: true,
        trim: true
    },
    city: {
        type: String,
        required: true,
        trim: true
    },
    dateStolen: {
        type: Date,
        required: true
    },
    description: {
        type: String,
        trim: true,
        maxlength: 500
    },
    email: {
        type: String,
        trim: true,
        lowercase: true
    },
    firDocument: {
        type: String // File path
    },
    status: {
        type: String,
        enum: ['pending', 'verified', 'rejected'],
        default: 'pending'
    },
    reportedAt: {
        type: Date,
        default: Date.now
    },
    ipAddress: String,
    verified: {
        type: Boolean,
        default: false
    }
}, {
    timestamps: true
});

// Add index for faster searches
reportSchema.index({ imei: 1 });
reportSchema.index({ status: 1 });

const Report = mongoose.model('Report', reportSchema);

// Statistics Schema
const statisticsSchema = new mongoose.Schema({
    totalChecks: {
        type: Number,
        default: 0
    },
    stolenReports: {
        type: Number,
        default: 0
    },
    usersProtected: {
        type: Number,
        default: 0
    },
    lastUpdated: {
        type: Date,
        default: Date.now
    }
});

const Statistics = mongoose.model('Statistics', statisticsSchema);

// Admin User Schema
const adminSchema = new mongoose.Schema({
    username: {
        type: String,
        required: true,
        unique: true
    },
    password: {
        type: String,
        required: true
    },
    email: String,
    role: {
        type: String,
        enum: ['admin', 'moderator'],
        default: 'moderator'
    },
    createdAt: {
        type: Date,
        default: Date.now
    }
});

const Admin = mongoose.model('Admin', adminSchema);

// ============================================
// HELPER FUNCTIONS
// ============================================

// Verify reCAPTCHA
async function verifyRecaptcha(token) {
    try {
        const response = await axios.post(
            `https://www.google.com/recaptcha/api/siteverify`,
            null,
            {
                params: {
                    secret: process.env.RECAPTCHA_SECRET_KEY,
                    response: token
                }
            }
        );
        return response.data.success;
    } catch (error) {
        console.error('reCAPTCHA verification error:', error);
        return false;
    }
}

// Validate IMEI using Luhn algorithm
function validateIMEI(imei) {
    if (!/^\d{15}$/.test(imei)) {
        return false;
    }
    
    let sum = 0;
    let isDouble = false;
    
    for (let i = imei.length - 1; i >= 0; i--) {
        let digit = parseInt(imei.charAt(i));
        
        if (isDouble) {
            digit *= 2;
            if (digit > 9) {
                digit -= 9;
            }
        }
        
        sum += digit;
        isDouble = !isDouble;
    }
    
    return (sum % 10) === 0;
}

// Sanitize input
function sanitizeInput(input) {
    if (typeof input !== 'string') return input;
    return input.replace(/<[^>]*>?/gm, '').trim();
}

// ============================================
// API ROUTES
// ============================================

// Health check
app.get('/api/health', (req, res) => {
    res.json({ status: 'ok', message: 'SafeBuy IMEI API is running' });
});

// Check IMEI
app.post('/api/check-imei', async (req, res) => {
    try {
        const { imei, recaptcha } = req.body;
        
        // Validate input
        if (!imei || !recaptcha) {
            return res.status(400).json({ error: 'IMEI and reCAPTCHA are required' });
        }
        
        // Verify reCAPTCHA
        const isRecaptchaValid = await verifyRecaptcha(recaptcha);
        if (!isRecaptchaValid) {
            return res.status(400).json({ error: 'reCAPTCHA verification failed' });
        }
        
        // Validate IMEI
        if (!validateIMEI(imei)) {
            return res.status(400).json({ error: 'Invalid IMEI number' });
        }
        
        // Check if IMEI exists in database
        const report = await Report.findOne({ imei: imei, status: { $ne: 'rejected' } });
        
        // Update statistics
        await Statistics.findOneAndUpdate(
            {},
            { 
                $inc: { totalChecks: 1, usersProtected: 1 },
                $set: { lastUpdated: new Date() }
            },
            { upsert: true }
        );
        
        if (report && report.status === 'verified') {
            // IMEI found in stolen database
            return res.json({
                status: 'stolen',
                brand: report.brand,
                model: report.model,
                city: report.city,
                reportDate: report.dateStolen,
                verified: report.verified
            });
        } else if (report && report.status === 'pending') {
            // Report is pending verification
            return res.json({
                status: 'not-found',
                message: 'This IMEI has been reported but is under verification'
            });
        } else {
            // IMEI not found (clean)
            return res.json({
                status: 'clean',
                message: 'This IMEI is not reported as stolen'
            });
        }
        
    } catch (error) {
        console.error('Error checking IMEI:', error);
        res.status(500).json({ error: 'Server error. Please try again later.' });
    }
});

// Report stolen device
app.post('/api/report-stolen', upload.single('fir'), async (req, res) => {
    try {
        const { imei, brand, model, city, dateStolen, description, email, recaptcha } = req.body;
        
        // Validate required fields
        if (!imei || !brand || !model || !city || !dateStolen || !recaptcha) {
            return res.status(400).json({ error: 'All required fields must be filled' });
        }
        
        // Verify reCAPTCHA
        const isRecaptchaValid = await verifyRecaptcha(recaptcha);
        if (!isRecaptchaValid) {
            return res.status(400).json({ error: 'reCAPTCHA verification failed' });
        }
        
        // Validate IMEI
        if (!validateIMEI(imei)) {
            return res.status(400).json({ error: 'Invalid IMEI number' });
        }
        
        // Check if IMEI already reported
        const existingReport = await Report.findOne({ imei: imei });
        if (existingReport) {
            return res.status(400).json({ error: 'This IMEI has already been reported' });
        }
        
        // Get IP address
        const ipAddress = req.ip || req.connection.remoteAddress;
        
        // Create report
        const report = new Report({
            imei: sanitizeInput(imei),
            brand: sanitizeInput(brand),
            model: sanitizeInput(model),
            city: sanitizeInput(city),
            dateStolen: new Date(dateStolen),
            description: description ? sanitizeInput(description) : undefined,
            email: email ? sanitizeInput(email) : undefined,
            firDocument: req.file ? req.file.path : undefined,
            ipAddress: ipAddress,
            status: req.file ? 'verified' : 'pending' // Auto-verify if FIR uploaded
        });
        
        await report.save();
        
        // Update statistics
        await Statistics.findOneAndUpdate(
            {},
            { 
                $inc: { stolenReports: 1 },
                $set: { lastUpdated: new Date() }
            },
            { upsert: true }
        );
        
        res.status(201).json({
            success: true,
            message: 'Report submitted successfully',
            reportId: report._id
        });
        
    } catch (error) {
        console.error('Error submitting report:', error);
        res.status(500).json({ error: 'Server error. Please try again later.' });
    }
});

// Get statistics
app.get('/api/statistics', async (req, res) => {
    try {
        let stats = await Statistics.findOne();
        
        if (!stats) {
            // Create default statistics
            stats = await Statistics.create({
                totalChecks: 0,
                stolenReports: 0,
                usersProtected: 0
            });
        }
        
        res.json({
            totalChecks: stats.totalChecks,
            stolenReports: stats.stolenReports,
            usersProtected: stats.usersProtected,
            lastUpdated: stats.lastUpdated
        });
        
    } catch (error) {
        console.error('Error fetching statistics:', error);
        res.status(500).json({ error: 'Server error' });
    }
});

// Admin: Get all reports (requires authentication - implement JWT)
app.get('/api/admin/reports', async (req, res) => {
    try {
        // TODO: Add authentication middleware
        
        const { status, page = 1, limit = 20 } = req.query;
        
        const query = status ? { status } : {};
        
        const reports = await Report.find(query)
            .sort({ createdAt: -1 })
            .limit(limit * 1)
            .skip((page - 1) * limit)
            .exec();
        
        const count = await Report.countDocuments(query);
        
        res.json({
            reports,
            totalPages: Math.ceil(count / limit),
            currentPage: page,
            total: count
        });
        
    } catch (error) {
        console.error('Error fetching reports:', error);
        res.status(500).json({ error: 'Server error' });
    }
});

// Admin: Update report status
app.patch('/api/admin/reports/:id', async (req, res) => {
    try {
        // TODO: Add authentication middleware
        
        const { id } = req.params;
        const { status, verified } = req.body;
        
        const report = await Report.findByIdAndUpdate(
            id,
            { status, verified },
            { new: true }
        );
        
        if (!report) {
            return res.status(404).json({ error: 'Report not found' });
        }
        
        res.json({ success: true, report });
        
    } catch (error) {
        console.error('Error updating report:', error);
        res.status(500).json({ error: 'Server error' });
    }
});

// 404 handler
app.use((req, res) => {
    res.status(404).json({ error: 'Endpoint not found' });
});

// Error handler
app.use((err, req, res, next) => {
    console.error(err.stack);
    res.status(500).json({ error: 'Something went wrong!' });
});

// ============================================
// START SERVER
// ============================================

const PORT = process.env.PORT || 5000;

app.listen(PORT, () => {
    console.log(`SafeBuy IMEI API server running on port ${PORT}`);
    console.log(`Environment: ${process.env.NODE_ENV || 'development'}`);
});