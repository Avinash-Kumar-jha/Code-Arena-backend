const User = require("../models/user");
const TokenBlacklist = require("../models/tokenBlacklist");
const validate = require('../utils/validator');
const bcrypt = require("bcrypt");
const jwt = require('jsonwebtoken');
const Submission = require("../models/submission");

const register = async (req, res) => {
    try {
        // validate the data
        validate(req.body); 
        const { firstName, emailId, password } = req.body;

        req.body.password = await bcrypt.hash(password, 10);
        req.body.role = 'user';
    
        const user = await User.create(req.body);
        const token = jwt.sign(
            { _id: user._id, emailId: emailId, role: 'user' },
            process.env.JWT_KEY,
            { expiresIn: 60 * 60 }
        );
        
        const reply = {
            firstName: user.firstName,
            emailId: user.emailId,
            _id: user._id,
            role: user.role,
        };
    
        res.cookie('token', token, { 
            maxAge: 60 * 60 * 1000,
            httpOnly: true,
            secure: process.env.NODE_ENV === 'production',
            sameSite: 'strict'
        });
        
        res.status(201).json({
            user: reply,
            message: "Logged in Successfully"
        });
    } catch (err) {
        res.status(400).send("Error: " + err.message);
    }
};

const login = async (req, res) => {
    try {
        const { emailId, password } = req.body;

        if (!emailId)
            throw new Error("Invalid Credentials");
        if (!password)
            throw new Error("Invalid Credentials");

        const user = await User.findOne({ emailId });

        if (!user)
            throw new Error("Invalid Credentials");

        const match = await bcrypt.compare(password, user.password);

        if (!match)
            throw new Error("Invalid Credentials");

        const reply = {
            firstName: user.firstName,
            emailId: user.emailId,
            _id: user._id,
            role: user.role,
        };

        const token = jwt.sign(
            { _id: user._id, emailId: emailId, role: user.role },
            process.env.JWT_KEY,
            { expiresIn: 60 * 60 }
        );
        
        res.cookie('token', token, { 
            maxAge: 60 * 60 * 1000,
            httpOnly: true,
            secure: process.env.NODE_ENV === 'production',
            sameSite: 'strict'
        });
        
        res.status(200).json({
            user: reply,
            message: "Logged in Successfully"
        });
    } catch (err) {
        res.status(401).send("Error: " + err.message);
    }
};

// Logout feature
const logout = async (req, res) => {
    try {
        const { token } = req.cookies;
        
        if (!token) {
            throw new Error("No token found");
        }

        const payload = jwt.decode(token);

        // Add token to blacklist with expiration
        await TokenBlacklist.create({
            token: token,
            expiresAt: new Date(payload.exp * 1000) // JWT exp is in seconds
        });

        // Clear the cookie
        res.cookie("token", null, { 
            expires: new Date(Date.now()),
            httpOnly: true,
            secure: process.env.NODE_ENV === 'production',
            sameSite: 'strict'
        });
        
        res.status(200).json({ message: "Logged Out Successfully" });
    } catch (err) {
        res.status(503).send("Error: " + err.message);
    }
};

const adminRegister = async (req, res) => {
    try {
        // validate the data
        validate(req.body); 
        const { firstName, emailId, password } = req.body;

        req.body.password = await bcrypt.hash(password, 10);
    
        const user = await User.create(req.body);
        const token = jwt.sign(
            { _id: user._id, emailId: emailId, role: user.role },
            process.env.JWT_KEY,
            { expiresIn: 60 * 60 }
        );
        
        res.cookie('token', token, { 
            maxAge: 60 * 60 * 1000,
            httpOnly: true,
            secure: process.env.NODE_ENV === 'production',
            sameSite: 'strict'
        });
        
        res.status(201).send("User Registered Successfully");
    } catch (err) {
        res.status(400).send("Error: " + err.message);
    }
};

const deleteProfile = async (req, res) => {
    try {
        const userId = req.result._id;
      
        // Delete user
        await User.findByIdAndDelete(userId);

        // Delete submissions (uncomment if needed)
        // await Submission.deleteMany({ userId });
    
        res.status(200).send("Deleted Successfully");
    } catch (err) {
        res.status(500).send("Internal Server Error: " + err.message);
    }
};

module.exports = { register, login, logout, adminRegister, deleteProfile };