from __future__ import annotations

import logging
import os
import secrets
import sqlite3
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timedelta, timezone
from io import BytesIO
from pathlib import Path
from typing import Iterator, Literal

import cloudinary
import cloudinary.uploader
import jwt
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, File, Header, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pwdlib import PasswordHash
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool
from starlette.staticfiles import StaticFiles

password_hasher = PasswordHash.recommended()

cloudinary.config(
    cloud_name="ywq1nmza",
    api_key="184542494378983",
    api_secret="AVtz_MXl8sThEkbO7qV1wo4OvVc",
)

conn = sqlite3.connect("database.db", check_same_thread=False)
app = FastAPI()

# Browser clients may call the public API from any deployed frontend domain.
# Authentication remains enforced by each endpoint; clients use Bearer tokens,
# so cookie credentials are intentionally disabled.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ------------tabels----------------
# -----------------------users tabel------------------------------
conn.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE,
        password TEXT NOT NULL,
        email TEXT NOT NULL UNIQUE
    )             
    """)
# -----------------------staff tabel------------------------------
conn.execute("""
    CREATE TABLE IF NOT EXISTS staff (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE,
        password TEXT NOT NULL,
        email TEXT NOT NULL UNIQUE,
        SALARY REAL NOT NULL,
        position TEXT NOT NULL
    )             
    """)
# ---------products tabel (ID-IMG-PRICE-selling_price-DESCRIPTION-CATEGORY-QUANTITY-min_quantity)--
conn.execute("""
    CREATE TABLE IF NOT EXISTS products (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        img_url TEXT NOT NULL,
        price REAL NOT NULL,
        selling_price REAL NOT NULL,
        description TEXT NOT NULL,
        category TEXT NOT NULL,
        quantity INTEGER NOT NULL,
        min_quantity INTEGER NOT NULL
    )             
    """)
# -----------------------orders tabel (ID-USERID-PRODUCTID-QUANTITY-TOTALPRICE-DATE)-----------
conn.execute("""
    CREATE TABLE IF NOT EXISTS orders (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        product_id INTEGER NOT NULL,
        quantity INTEGER NOT NULL,
        total_price REAL NOT NULL,
        date TEXT NOT NULL,
        order_status TEXT DEFAULT 'pending',
        FOREIGN KEY (user_id) REFERENCES users(id),
        FOREIGN KEY (product_id) REFERENCES products(id)
    )             
    """)
# -----------------------Admin tabel------------------------------
conn.execute("""
    CREATE TABLE IF NOT EXISTS admin (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE,
        password TEXT NOT NULL,
        email TEXT NOT NULL UNIQUE
    )             
    """)


# ------------Create a Pydantic model ----------------------------
class UserCreate(BaseModel):
    username: str
    password: str
    email: str


class UserLogin(BaseModel):
    username: str
    password: str


class StaffCreate(BaseModel):
    username: str
    password: str
    email: str
    SALARY: float
    position: str


class StaffLogin(BaseModel):
    username: str
    password: str


class ProductCreate(BaseModel):
    img_url: str
    price: float
    selling_price: float
    description: str
    category: str
    quantity: int
    min_quantity: int
    


class OrderCreate(BaseModel):
    user_id: int
    product_id: int
    quantity: int
    total_price: float
    date: str
    order_status: str

class OrderUpdate(BaseModel):
    user_id: int
    product_id: int
    quantity: int
    total_price: float
    date: str
    order_status: str

class AdminCreate(BaseModel):
    username: str
    password: str
    email: str


class AdminLogin(BaseModel):
    username: str
    password: str


class ProductUpdate(BaseModel):
    img_url: str
    price: float
    selling_price: float
    description: str
    category: str
    quantity: int
    min_quantity: int

# ------------------creat-tokens-----------------------
SECRET_KEY = "e-commerce_secret_key"
ALGORITHM = "HS256"


def create_access_token(data: dict):
    to_encode = data.copy()
    token = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return token


def requires_admin(
    credentials: HTTPAuthorizationCredentials = Depends(HTTPBearer()),
):
    try:
        payload = jwt.decode(credentials.credentials, SECRET_KEY, algorithms=[ALGORITHM], options={"require": ["exp"]})
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token has expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token")

    if payload.get("role") != "admin" or not payload.get("sub"):
        raise HTTPException(status_code=403, detail="Admin privileges required")
    return payload


def requires_staff(
    credentials: HTTPAuthorizationCredentials = Depends(HTTPBearer()),
):
    try:
        payload = jwt.decode(credentials.credentials, SECRET_KEY, algorithms=[ALGORITHM])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token has expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token")

    if payload.get("role") != "staff" or not payload.get("sub"):
        raise HTTPException(status_code=403, detail="Staff privileges required")
    return payload


def requires_user(
    credentials: HTTPAuthorizationCredentials = Depends(HTTPBearer()),
):
    try:
        payload = jwt.decode(credentials.credentials, SECRET_KEY, algorithms=[ALGORITHM])
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid or expired token")
    if payload.get("role") != "user" or not payload.get("sub"):
        raise HTTPException(status_code=403, detail="User privileges required")
    return payload

@app.post("/upload-image" , dependencies=[Depends(requires_admin)])
def upload_image(image: UploadFile = File(...)):
    if not image.content_type or not image.content_type.startswith("image/"):
        raise HTTPException(status_code=400, detail="Please upload an image file.")
    try:
        result = cloudinary.uploader.upload(image.file, folder="b-laban")
        return {
            "message": "Image uploaded successfully",
            "img_url": result["secure_url"],
        }
    except Exception as error:
        print("Cloudinary upload error:", repr(error))
        raise HTTPException(status_code=500, detail=str(error))
    finally:
        image.file.close()


# ------------------Authentication-----------------------
# hash password
def hash_password(password: str) -> str:
    ph = password_hasher
    return ph.hash(password)

# register user
@app.post("/register-user")
def register_user(user: UserCreate):
    hashed_password = hash_password(user.password)
    try:
        conn.execute(
            "INSERT INTO users (username, password, email) VALUES (?, ?, ?)",
            (user.username, hashed_password, user.email),
        )
        conn.commit()
        return {"message": "User registered successfully"}
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=400, detail="Username or email already exists")
    
# login user
@app.post("/login-user")
def login_user(user: UserLogin):
    cursor = conn.execute(
        "SELECT * FROM users WHERE username = ?", (user.username,)
    )
    user_data = cursor.fetchone()
    if not user_data:
        raise HTTPException(status_code=400, detail="Invalid username or password")
    
    stored_password = user_data[2]  # Assuming password is the third column
    ph = password_hasher
    if not ph.verify(user.password, stored_password):
        raise HTTPException(status_code=400, detail="Invalid username or password")
    
    access_token = create_access_token({"sub": user.username, "role": "user"})
    return {"access_token": access_token, "token_type": "bearer"}

# edit user
@app.put("/edit-user/{user_id}" , dependencies=[Depends(requires_admin)])
def edit_user(user_id: int, user: UserCreate):
    hashed_password = hash_password(user.password)
    try:
        conn.execute(
            "UPDATE users SET username = ?, password = ?, email = ? WHERE id = ?",
            (user.username, hashed_password, user.email, user_id),
        )
        conn.commit()
        return {"message": "User updated successfully"}
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=400, detail="Username or email already exists")
    
# delete user
@app.delete("/delete-user/{user_id}" , dependencies=[Depends(requires_admin)])
def delete_user(user_id: int):
    conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
    conn.commit()
    return {"message": "User deleted successfully"}



#----------------------authentication for admins-----------------------
@app.post("/register-admin")
def register_admin(
    admin: AdminCreate,
    credentials: HTTPAuthorizationCredentials | None = Depends(HTTPBearer(auto_error=False)),
):
    if conn.execute("SELECT 1 FROM admin LIMIT 1").fetchone():
        if credentials is None:
            raise HTTPException(status_code=401, detail="Admin token required")
        requires_admin(credentials)
    hashed_password = hash_password(admin.password)
    try:
        conn.execute(
            "INSERT INTO admin (username, password, email) VALUES (?, ?, ?)",
            (admin.username, hashed_password, admin.email),
        )
        conn.commit()
        return {"message": "Admin registered successfully"}
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=400, detail="Username or email already exists")


@app.post("/login-admin")
def login_admin(admin: AdminLogin):
    admin_data = conn.execute(
        "SELECT id, username, password FROM admin WHERE username = ?",
        (admin.username,),
    ).fetchone()
    if not admin_data:
        raise HTTPException(status_code=400, detail="Invalid username or password")
    if not password_hasher.verify(admin.password, admin_data[2]):
        raise HTTPException(status_code=400, detail="Invalid username or password")

    token = create_access_token({"sub": admin_data[1], "role": "admin", "exp": datetime.now(timezone.utc) + timedelta(minutes=90)})
    return {"access_token": token, "token_type": "bearer"}


#----------------------authentication for staff-----------------------
@app.post("/register-staff" , dependencies=[Depends(requires_admin)])
def register_staff(staff: StaffCreate):
    hashed_password = hash_password(staff.password)
    try:
        conn.execute(
            "INSERT INTO staff (username, password, email, SALARY, position) VALUES (?, ?, ?, ?, ?)",
            (staff.username, hashed_password, staff.email, staff.SALARY, staff.position),
        )
        conn.commit()
        return {"message": "Staff registered successfully"}
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=400, detail="Username or email already exists")
    
@app.post("/login-staff")
def login_staff(staff: StaffLogin):
    staff_data = conn.execute(
        "SELECT id, username, password FROM staff WHERE username = ?",
        (staff.username,),
    ).fetchone()
    if not staff_data:
        raise HTTPException(status_code=400, detail="Invalid username or password")
    if not password_hasher.verify(staff.password, staff_data[2]):
        raise HTTPException(status_code=400, detail="Invalid username or password")

    token = create_access_token({"sub": staff_data[1], "role": "staff"})
    return {"access_token": token, "token_type": "bearer"}

@app.get("/staff-only")
def staff_only(payload: dict = Depends(requires_staff)):
    if payload.get("role") != "staff":
        raise HTTPException(status_code=403, detail="Staff privileges required")
    return {"message": "Welcome, staff member!"}    

@app.delete("/delete-staff/{staff_id}" , dependencies=[Depends(requires_admin)])
def delete_staff(staff_id: int):
    conn.execute("DELETE FROM staff WHERE id = ?", (staff_id,))
    conn.commit()
    return {"message": "Staff deleted successfully"}

#----------------------end_point_for_products--------------------
#---------------add_product----------------------
@app.post("/add-product" , dependencies=[Depends(requires_admin)])   
def add_product(product: ProductCreate):
    try:
        conn.execute(
            "INSERT INTO products (img_url, price, selling_price, description, category, quantity, min_quantity) VALUES (?, ?, ?, ?,?, ?, ?)",
            (product.img_url, product.price, product.selling_price, product.description, product.category, product.quantity, product.min_quantity),
        )
        conn.commit()
        return {"message": "Product added successfully"}
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=400, detail="Error adding product")
    
#------------------get_products----------------------
@app.get("/get-products")
def get_products():
    cursor = conn.execute("SELECT * FROM products")
    products = cursor.fetchall()
    return {"products": products}

#----------------edit_product--------------------
@app.put("/edit-product/{product_id}" , dependencies=[Depends(requires_admin)])
def edit_product(product_id: int, product: ProductUpdate):
    conn.execute(
        "UPDATE products SET img_url = ?, price = ?, selling_price = ?, description = ?, category = ?, quantity = ?, min_quantity = ? WHERE id = ?",
        (product.img_url, product.price, product.selling_price, product.description, product.category, product.quantity, product.min_quantity, product_id),
    )
    conn.commit()
    return {"message": "Product updated successfully"}

#----------------delete_product--------------------
@app.delete("/delete-product/{product_id}" , dependencies=[Depends(requires_admin)])
def delete_product(product_id: int):
    conn.execute("DELETE FROM products WHERE id = ?", (product_id,))
    conn.commit()
    return {"message": "Product deleted successfully"}

#------------------end_point_for_orders--------------------
#----------------add_order----------------------
@app.post("/add-order")
def add_order(order: OrderCreate, payload: dict = Depends(requires_user)):
    user = conn.execute("SELECT id FROM users WHERE username = ?", (payload["sub"],)).fetchone()
    if not user or user[0] != order.user_id:
        raise HTTPException(status_code=403, detail="Order must belong to the logged in user")
    try:
        conn.execute(
            "INSERT INTO orders (user_id, product_id, quantity, total_price, date , order_status) VALUES (?, ?, ?, ?, ?, ?)",
            (order.user_id, order.product_id, order.quantity, order.total_price, order.date, order.order_status),
        )
        conn.commit()
        return {"message": "Order added successfully"}
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=400, detail="Error adding order")   
    
    
#-------------------get_orders----------------------
@app.get("/get-orders" , dependencies=[Depends(requires_admin)])
def get_orders():
    cursor = conn.execute("SELECT * FROM orders")
    orders = cursor.fetchall()
    return {"orders": orders}

#----------------edit_order--------------------
@app.put("/edit-order/{order_id}" , dependencies=[Depends(requires_admin)])
def edit_order(order_id: int, order: OrderUpdate):
    conn.execute(
        "UPDATE orders SET user_id = ?, product_id = ?, quantity = ?, total_price = ?, date = ?, order_status = ? WHERE id = ?",
        (order.user_id, order.product_id, order.quantity, order.total_price, order.date, order.order_status, order_id),
    )
    conn.commit()
    return {"message": "Order updated successfully"}

#----------------delete_order--------------------
@app.delete("/delete-order/{order_id}" , dependencies=[Depends(requires_admin)])
def delete_order(order_id: int):
    conn.execute("DELETE FROM orders WHERE id = ?", (order_id,))
    conn.commit()
    return {"message": "Order deleted successfully"}
