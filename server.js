import express from "express";
import cors from "cors";
import jwt from "jsonwebtoken";
import bcrypt from "bcrypt";
import cookieParser from "cookie-parser";
import db from "./config/database.js"; 
import user from "./controller/user.js";
import projecteur from "./controller/projecteur.js";
import reservation from "./controller/reservation.js";


const app = express();
const Port = process.env.PORT || 8081;
const FRONTEND_URL = process.env.FRONTEND_URL || "http://localhost:5173";
const JWT_SECRET = process.env.JWT_SECRET || "votre-secret-jwt-tres-securise";


app.use(express.json());
app.use(
    cors({
        origin: [FRONTEND_URL, "http://localhost:5173"], 
        methods: ["POST", "GET", "PUT", "DELETE"],
        credentials: true,
    })
);
app.use(cookieParser());

const verifyUser = (req, res, next) => {
    const token = req.cookies.token;
    if (!token) {
        return res.json({ Error: "Vous n'êtes pas autorisé" });
    } else {
        jwt.verify(token, JWT_SECRET, (error, decoded) => {
            if (error) {
                return res.json({ Error: "Le token n'est pas correct" });
            } else {
                req.name = decoded.name;
                next();
            }
        });
    }
};

const isAdmin = (req, res, next) => {
    const user = req.user;
    if (user.role !== "admin") {
        return res.status(403).json({ Error: "Vous n'êtes pas autorisé" });
    }
    next();
};

app.post("/login", (req, res) => {
    const sql = "SELECT * FROM users WHERE email = ?";

    db.get(sql, [req.body.email], (err, row) => {
        if (err) return res.json({ Error: "Login error in server" });
        if (row) {
            bcrypt.compare(req.body.password.toString(), row.password, (err, response) => {
                if (err) return res.json({ Error: "Erreur lors de la comparaison" });
                if (response) {
                    const name = row.name;
                    const token = jwt.sign({ name }, JWT_SECRET, { expiresIn: "1d" });
                    
                    res.cookie("token", token, { 
                        httpOnly: true,
                        secure: true, 
                        sameSite: 'none'
                    });
                    
                    return res.json({ Status: "Succes" });
                } else {
                    return res.json({ Error: "Mot de passe incorrect" });
                }
            });
        } else {
            return res.json({ Error: "Pas d'email" });
        }
    });
});

app.get("/", (req, res) => {
    const token = req.cookies.token;
    if (!token) {
        return res.json({ Status: "Succes", name: null, message: "Simple access granted (Not Authenticated)" });
    }
    jwt.verify(token, JWT_SECRET, (error, decoded) => {
        if (error) {
            return res.json({ Status: "Succes", name: null, message: "Token Invalid" });
        } else {
            return res.json({ Status: "Succes", name: decoded.name });
        }
    });
});

app.get("/logout", (req, res) => {
    res.clearCookie("token", { secure: true, sameSite: 'none' });
    return res.json({ Status: "Succes" });
});

app.post("/register", user.register);
app.get("/users", verifyUser, isAdmin, user.getAll);
app.get("/users/:id", verifyUser, user.getOne);
app.put("/users/:id", verifyUser, user.update);
app.delete("/users/:id", verifyUser, isAdmin, user.delete);

app.post("/projecteur/add", verifyUser, isAdmin, projecteur.add);
app.get("/projecteur", projecteur.getAll); // Rendu public
app.get("/projecteur/:id", projecteur.getOne); // Rendu public
app.put("/projecteur/:id", verifyUser, isAdmin, projecteur.update);
app.delete("/projecteur/:id", verifyUser, isAdmin, projecteur.delete);

app.post("/reservation/add", verifyUser, reservation.add);
app.get("/reservation/:id", verifyUser, reservation.getOne);
app.put("/reservation/:id", verifyUser, reservation.update);
app.get("/reservation", verifyUser, reservation.getAll);

app.get('/api', (req, res) => {
    res.send('API is running!');
});


app.listen(Port, (error) => {
    if (!error) {
        console.log(`Server bien demarré sur le port: http://localhost:${Port}`);
    } else {
        console.log(error);
    }
});


export default app;