require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const User = require('./models/User');
const Project = require('./models/Project');
const Task = require('./models/Task');
const { verifyToken, isAdmin } = require('./middleware/auth');

const app = express();
app.use(express.json());
app.use(cors());
// --- WELCOME ROUTE ---
app.get('/', (req, res) => {
  res.send('Welcome to my Project Manager API! The server is running perfectly.');
});


// --- 1. AUTHENTICATION ---
app.post('/api/auth/signup', async (req, res) => {
  try {
    const { name, email, password, role } = req.body;
    const salt = await bcrypt.genSalt(10);
    const hashedPassword = await bcrypt.hash(password, salt);
    
    const newUser = new User({ name, email, password: hashedPassword, role });
    await newUser.save();
    res.status(201).json({ message: 'User created successfully' });
  } catch (error) {
    res.status(400).json({ error: error.message });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    const user = await User.findOne({ email });
    if (!user) return res.status(404).json({ error: 'User not found' });

    const validPass = await bcrypt.compare(password, user.password);
    if (!validPass) return res.status(400).json({ error: 'Invalid password' });

    const token = jwt.sign({ id: user._id, role: user.role }, process.env.JWT_SECRET, { expiresIn: '1d' });
    res.json({ token, role: user.role });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// --- 2. PROJECTS (Admin only creates) ---
app.post('/api/projects', verifyToken, isAdmin, async (req, res) => {
  try {
    const newProject = new Project({ ...req.body, owner: req.user.id });
    await newProject.save();
    res.status(201).json(newProject);
  } catch (error) {
    res.status(400).json({ error: error.message });
  }
});

app.get('/api/projects', verifyToken, async (req, res) => {
  // Admins see all, members see projects they are part of
  const filter = req.user.role === 'Admin' ? {} : { members: req.user.id };
  const projects = await Project.find(filter).populate('members', 'name email');
  res.json(projects);
});

// --- 3. TASKS ---
app.post('/api/tasks', verifyToken, isAdmin, async (req, res) => {
  try {
    const newTask = new Task(req.body);
    await newTask.save();
    res.status(201).json(newTask);
  } catch (error) {
    res.status(400).json({ error: error.message });
  }
});

app.put('/api/tasks/:id/status', verifyToken, async (req, res) => {
  try {
    // Both Admin and assigned Members can update task status
    const task = await Task.findById(req.params.id);
    if (!task) return res.status(404).json({ error: 'Task not found' });
    
    if (req.user.role !== 'Admin' && task.assignedTo.toString() !== req.user.id) {
        return res.status(403).json({ error: 'Not authorized to update this task' });
    }

    task.status = req.body.status;
    await task.save();
    res.json(task);
  } catch (error) {
    res.status(400).json({ error: error.message });
  }
});

// --- 4. DASHBOARD (Aggregated Data) ---
app.get('/api/dashboard', verifyToken, async (req, res) => {
  try {
    const filter = req.user.role === 'Admin' ? {} : { assignedTo: req.user.id };
    const tasks = await Task.find(filter);
    
    const now = new Date();
    const stats = {
      total: tasks.length,
      todo: tasks.filter(t => t.status === 'Todo').length,
      inProgress: tasks.filter(t => t.status === 'In Progress').length,
      done: tasks.filter(t => t.status === 'Done').length,
      overdue: tasks.filter(t => t.dueDate < now && t.status !== 'Done').length
    };

    res.json(stats);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// --- CONNECT DB & START ---
mongoose.connect(process.env.MONGO_URI)
  .then(() => {
    app.listen(process.env.PORT || 3000, () => console.log('Server running on port ' + (process.env.PORT || 3000)));
  })
  .catch(err => console.log(err));