import { Prop, Schema, SchemaFactory } from '@nestjs/mongoose';
import { HydratedDocument } from 'mongoose';

export type UserDocument = HydratedDocument<User>;

@Schema({ timestamps: true, versionKey: false })
export class User {
  @Prop({ required: true, trim: true, maxlength: 80 })
  name: string;

  @Prop({
    required: true,
    unique: true,
    lowercase: true,
    trim: true,
    index: true,
  })
  email: string;

  @Prop({ required: true, select: false })
  password: string;

  @Prop({ type: String, trim: true, maxlength: 25, default: null })
  phone?: string | null;

  @Prop({ type: String, maxlength: 500, default: null })
  avatar?: string | null;

  @Prop({ default: true })
  isActive: boolean;

  @Prop({ default: 0, select: false })
  tokenVersion: number;
}

export const UserSchema = SchemaFactory.createForClass(User);

UserSchema.set('toJSON', {
  transform: (_document, result) => {
    const sanitized = result as Partial<User>;
    delete sanitized.password;
    delete sanitized.tokenVersion;
    return sanitized;
  },
});
