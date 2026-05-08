require("dotenv").config();
const express = require("express");
const cors = require("cors");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const { createClient } = require("@supabase/supabase-js");

const app = express();
app.use(cors());
app.use(express.json());

// Supabase connection
const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_KEY
);

// Middleware 
const verifyToken = (req, res, next) => {
  const token = req.headers.authorization;

  if (!token) {
    return res.status(403).json({ error: "No token" });
  }

  jwt.verify(token, process.env.JWT_SECRET, (err, decoded) => {
    if (err) return res.status(401).json({ error: "Invalid token" });

    req.user = decoded;
    next();
  });
};

// Test route
app.get("/", (req, res) => {
  res.send("API running 🚀");
});


// REGISTER
app.post("/api/auth/register", async (req, res) => {
  const { name, email, password, phone, address } = req.body;

  const hashedPassword = await bcrypt.hash(password, 10);

  const { error } = await supabase
    .from("users")
    .insert([
      { name, email, password: hashedPassword, phone, address }
    ]);

  if (error) return res.status(400).json(error);

  res.json({ message: "User registered successfully" });
});


// LOGIN
app.post("/api/auth/login", async (req, res) => {
  const { email, password } = req.body;

  const { data: user } = await supabase
    .from("users")
    .select("*")
    .eq("email", email)
    .single();

  if (!user) {
    return res.status(400).json({ error: "User not found" });
  }

  const match = await bcrypt.compare(password, user.password);
  if (!match) {
    return res.status(400).json({ error: "Invalid password" });
  }

  const token = jwt.sign(
    { id: user.id },
    process.env.JWT_SECRET,
    { expiresIn: "1h" }
  );

  delete user.password;

  res.json({ token, user });
});

// PROFILE
app.get("/api/profile", verifyToken, async (req, res) => {
  const userId = req.user.id;

  const { data, error } = await supabase
    .from("users")
    .select("id, name, email, phone, address")
    .eq("id", userId)
    .single();

  if (error) return res.status(400).json(error);

  res.json(data);
});


// PRODUCTS
app.get("/api/products", verifyToken, async (req, res) => {
  const { data, error } = await supabase
    .from("products")
    .select("*");

  if (error) return res.status(400).json(error);

  res.json(data);
});


// ORDERS
app.get("/api/orders-full", verifyToken, async (req, res) => {
  const userId = req.user.id;

  const { data, error } = await supabase
    .from("orders")
    .select(`
      id,
      status,
      total_price,
      order_items (
        quantity,
        price,
        products (
          name,
          price
        )
      )
    `)
    .eq("user_id", userId);

  if (error) return res.status(400).json(error);

  res.json(data);
});

// CART
// ADD TO CART
app.post("/api/cart/add", verifyToken, async (req, res) => {
  const userId = req.user.id;
  const { product_id, quantity } = req.body;
  const qty = quantity || 1;

  const { data: product } = await supabase
    .from("products")
    .select("stock")
    .eq("id", product_id)
    .single();

  if (product.stock < qty) {
    return res.status(400).json({ message: "Out of stock" });
  }

  const { data: existing } = await supabase
    .from("cart")
    .select("*")
    .eq("user_id", userId)
    .eq("product_id", product_id)
    .maybeSingle();

  if (existing) {
    await supabase
      .from("cart")
      .update({ quantity: existing.quantity + qty })
      .eq("id", existing.id);
  } else {
    await supabase.from("cart").insert([
      { user_id: userId, product_id, quantity: qty }
    ]);
  }

  await supabase
    .from("products")
    .update({ stock: product.stock - qty })
    .eq("id", product_id);

  res.json({ message: "Added to cart" });
});

// GET CART
app.get("/api/cart", verifyToken, async (req, res) => {
  const { data } = await supabase
    .from("cart")
    .select(`
      id,
      quantity,
      products (id,name,price,url)
    `)
    .eq("user_id", req.user.id);

  res.json(data);
});

// REMOVE FROM CART
app.post("/api/cart/remove", verifyToken, async (req, res) => {
  const { cart_id } = req.body;

  const { data: item } = await supabase
    .from("cart")
    .select("product_id, quantity")
    .eq("id", cart_id)
    .single();

  const { data: product } = await supabase
    .from("products")
    .select("stock")
    .eq("id", item.product_id)
    .single();

  await supabase
    .from("products")
    .update({ stock: product.stock + item.quantity })
    .eq("id", item.product_id);

  await supabase.from("cart").delete().eq("id", cart_id);

  res.json({ message: "Removed" });
});

// START SERVER

app.listen(process.env.PORT || 5000, () => {
  console.log(`Server running on port ${process.env.PORT || 5000}`);
});