const jwt = require("jsonwebtoken");
const User = require("../models/user");
const TokenBlacklist = require("../models/tokenBlacklist");

const adminMiddleware = async (req, res, next) => {
    try {
        const { token } = req.cookies;
        
        if (!token) {
            throw new Error("Token is not present");
        }

        const payload = jwt.verify(token, process.env.JWT_KEY);

        const { _id } = payload;

        if (!_id) {
            throw new Error("Invalid token");
        }

        // Check if user has admin role
        if (payload.role !== 'admin') {
            throw new Error("Unauthorized: Admin access required");
        }

        const result = await User.findById(_id);

        if (!result) {
            throw new Error("User Doesn't Exist");
        }

        // Double check user role from database
        if (result.role !== 'admin') {
            throw new Error("Unauthorized: Admin access required");
        }

        // Check if token is in blacklist (logged out)
        const isBlocked = await TokenBlacklist.findOne({ token });

        if (isBlocked) {
            throw new Error("Invalid Token");
        }

        req.result = result;
        next();
    } catch (err) {
        res.status(401).send("Error: " + err.message);
    }
};

module.exports = adminMiddleware;