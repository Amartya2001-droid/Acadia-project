import { createContext, useContext, useEffect, useState } from 'react';
import { 
  onAuthStateChanged, 
  signInWithEmailAndPassword, 
  signOut 
} from 'firebase/auth';
import { doc, getDoc } from 'firebase/firestore';
import { auth, db } from './firebase';

const AuthContext = createContext(null);

export const useAuth = () => {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
};

export const AuthProvider = ({ children }) => {
  const [user, setUser] = useState(null);
  const [userData, setUserData] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const unsubscribe = onAuthStateChanged(auth, async (firebaseUser) => {
      try {
        if (!firebaseUser) { setUser(null); setUserData(null); return; }
        const token = await firebaseUser.getIdTokenResult(true);
        const role = token.claims.role;
        if (token.claims.email_verified !== true || !['officer', 'supervisor', 'admin'].includes(role)) {
          await signOut(auth);
          setUser(null); setUserData(null); return;
        }
        const profile = await getDoc(doc(db, 'staff', firebaseUser.uid));
        setUserData({...profile.data(), email: firebaseUser.email, role});
        setUser(firebaseUser);
      } catch {
        setUser(null); setUserData(null);
      } finally {
        setLoading(false);
      }
    });
    return () => unsubscribe();
  }, []);

  const login = async (email, password) => {
    try {
      const result = await signInWithEmailAndPassword(auth, email, password);
      const token = await result.user.getIdTokenResult(true);
      if (token.claims.email_verified !== true || !['officer', 'supervisor', 'admin'].includes(token.claims.role)) {
        await signOut(auth);
        return { success: false, error: 'An approved staff account is required.' };
      }
      return { success: true, user: result.user };
    } catch {
      return { success: false, error: 'Sign-in failed.' };
    }
  };

  const register = async () => ({
    success: false,
    error: 'Staff accounts must be provisioned by an administrator.'
  });

  const logout = async () => {
    try {
      await signOut(auth);
      return { success: true };
    } catch (error) {
      console.error('Logout error:', error);
      return { success: false, error: error.message };
    }
  };

  const value = {
    user,
    userData,
    loading,
    login,
    register,
    logout,
    isAuthenticated: !!user
  };

  return (
    <AuthContext.Provider value={value}>
      {children}
    </AuthContext.Provider>
  );
};
