const express = require('express');
const path = require('path');
const cookieSession = require('cookie-session');
const bcrypt = require('bcrypt');
const dbConnection = require('./database');
const { body, validationResult } = require('express-validator');

const app = express();
app.use(express.urlencoded({ extended: false }))

app.set('views', path.join(__dirname, '..', 'views'));
app.set('view engine', 'ejs');

app.use(cookieSession({
    name: 'session',
    keys: ['key1', 'key2'],
    maxAge: 3600 * 1000 // 1hr
}))
// Declaring Custom Middleware (จากรูป image_e80a2d.png)
const ifNotLoggedIn = (req, res, next) => {
    if (!req.session.isLoggedIn) {
        return res.render('login-register.ejs');
    }
    next();
}
const ifLoggedIn = (req, res, next) => {
    if (req.session.isLoggedIn) {
        return res.redirect('/home');
    }
    next();
}



// root page 
app.get('/', ifNotLoggedIn, (req, res) => {
    dbConnection.execute("SELECT name FROM users WHERE id = ?", [req.session.userID])
        .then(([rows]) => {
            res.render('home', {
                name: rows[0].name
            });
        }).catch(err => {
            if (err) throw err;
        });
});

// register page
app.post('/register', ifLoggedIn, [
    body('user_email', 'Invalid Email Address!').isEmail().normalizeEmail(),
    body('user_email', 'This email already in use!').custom(async (value) => {
        const [rows] = await dbConnection.execute('SELECT email FROM users WHERE email = ?', [value]);
        if (rows.length > 0) {
            return Promise.reject('This email already in use!');
        }
    }),
    body('user_name', 'Username is empty!').trim().not().isEmpty(),
    body('user_pass', 'The password must be of minimum length 6 characters').trim().isLength({ min: 6 })
], (req, res) => {
    const validation_result = validationResult(req);
    const { user_name, user_pass, user_email } = req.body;

    if (validation_result.isEmpty()) {
        bcrypt.hash(user_pass, 12).then((hash_pass) => {
            dbConnection.execute("INSERT INTO users (name, email, password) VALUES (?, ?, ?)", [user_name, user_email, hash_pass])
                .then((result) => {
                    res.send(`Your account has been created successfully, Now you can <a href="/">Login</a>`);
                }).catch(err => {
                    if (err) throw err;
                })
        }).catch(err => {
            if (err) throw err;
        })
    } else {
        let allErrors = validation_result.array().map((error) => {
            return error.msg;
        })

        res.render('login-register', {
            register_error: allErrors,
            old_data: req.body
        })
    }
});

// login page
app.post('/login', ifLoggedIn, [
    body('user_email', 'Invalid Email Address!').isEmail(),
    body('user_pass', 'Password is empty!').trim().not().isEmpty()
], (req, res) => {
    const validation_result = validationResult(req);
    const { user_email, user_pass } = req.body;

    if (validation_result.isEmpty()) {
        dbConnection.execute('SELECT password FROM users WHERE email = ?', [user_email])
            .then(([rows]) => {
                if (rows.length == 0) {
                    res.render('login-register', {
                        login_error: ['Email is not registered'],
                        old_data: req.body
                    })
                } else {
                    bcrypt.compare(user_pass, rows[0].password).then(is_password_correct => {
                        if (is_password_correct) {
                            return dbConnection.execute('SELECT id FROM users WHERE email = ?', [user_email])
                                .then(([rows]) => {
                                    req.session.isLoggedIn = true;
                                    req.session.userID = rows[0].id;
                                    res.redirect('/');
                                }).catch(err => {
                                    if (err) throw err;
                                })
                        } else {
                            res.render('login-register', {
                                login_error: ['Password is incorrect'],
                                old_data: req.body
                            })
                        }
                    }).catch(err => {
                        if (err) throw err;
                    })
                }
            }).catch(err => {
                if (err) throw err;
            })
    } else {
        let allErrors = validation_result.array().map((error) => {
            return error.msg;
        })

        res.render('login-register', {
            login_error: allErrors,
            old_data: req.body
        })
    }
});

app.get('/logout', (req, res) => {
    req.session = null;
    res.redirect('/');
});
// Logout
app.get('/logout', (req, res) => {
    // session destroy
    req.session = null;
    res.redirect('/');
})
app.listen(3000, () => console.log("Server is running on http://localhost:3000"));
