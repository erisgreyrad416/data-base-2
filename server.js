const express = require('express');
const cors = require('cors');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcryptjs');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;

// Middleware
app.use(cors());
app.use(express.json());

// Base de datos SQLite (se crea un archivo local en Railway)
const dbPath = path.resolve(__dirname, 'database.sqlite');
const db = new sqlite3.Database(dbPath, (err) => {
    if (err) console.error('Error al abrir la base de datos:', err.message);
    else console.log('Conectado a la base de datos SQLite.');
});

// Crear tabla de usuarios si no existe
db.run(`CREATE TABLE IF NOT EXISTS usuarios (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    nombre TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL
)`);

// RUTA DE REGISTRO
app.post('/registro', async (req, res) => {
    const { nombre, email, password } = req.body;

    if (!nombre || !email || !password) {
        return res.status(400).json({ message: "Todos los campos son obligatorios" });
    }

    try {
        const hashedPassword = await bcrypt.hash(password, 10);
        const sql = `INSERT INTO usuarios (nombre, email, password) VALUES (?, ?, ?)`;
        
        db.run(sql, [nombre, email, hashedPassword], function(err) {
            if (err) {
                if (err.message.includes('UNIQUE')) {
                    return res.status(400).json({ message: "El correo ya está registrado" });
                }
                return res.status(500).json({ message: "Error al registrar usuario" });
            }
            res.status(201).json({ message: "Usuario registrado con éxito", id: this.lastID });
        });
    } catch (error) {
        res.status(500).json({ message: "Error en el servidor" });
    }
});

// RUTA DE INICIO DE SESIÓN
app.post('/login', (req, res) => {
    const { email, password } = req.body;

    if (!email || !password) {
        return res.status(400).json({ message: "Email y contraseña requeridos" });
    }

    const sql = `SELECT * FROM usuarios WHERE email = ?`;
    db.get(sql, [email], async (err, user) => {
        if (err) return res.status(500).json({ message: "Error en el servidor" });
        if (!user) return res.status(400).json({ message: "Usuario no encontrado" });

        const validPassword = await bcrypt.compare(password, user.password);
        if (!validPassword) return res.status(400).json({ message: "Contraseña incorrecta" });

        res.json({ 
            message: "Inicio de sesión exitoso", 
            user: { id: user.id, nombre: user.nombre, email: user.email } 
        });
    });
});

app.get('/', (req, res) => {
    res.send('Servidor de Red-krgas funcionando correctamente.');
});

app.listen(PORT, () => {
    console.log(`Servidor corriendo en puerto ${PORT}`);
});
