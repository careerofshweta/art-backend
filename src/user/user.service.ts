import { Injectable, NotFoundException } from '@nestjs/common';
import { InjectModel } from '@nestjs/mongoose';
import { Model } from 'mongoose';
import { User, UserDocument } from './schemas/user.schema';
import { UpdateProfileDto } from './dto/update-profile.dto';

@Injectable()
export class UserService {
  constructor(@InjectModel(User.name) private readonly users: Model<User>) {}

  async findByEmailWithSecrets(email: string): Promise<UserDocument | null> {
    return this.users
      .findOne({ email: email.toLowerCase() })
      .select('+password +tokenVersion')
      .exec();
  }

  async findByIdWithTokenVersion(id: string): Promise<UserDocument | null> {
    return this.users.findById(id).select('+tokenVersion').exec();
  }

  async findPublicById(id: string): Promise<UserDocument> {
    const user = await this.users.findById(id).exec();
    if (!user) throw new NotFoundException('User not found');
    return user;
  }

  async create(data: {
    name: string;
    email: string;
    password: string;
  }): Promise<UserDocument> {
    return this.users.create(data);
  }

  async updateProfile(id: string, data: UpdateProfileDto) {
    const user = await this.users.findByIdAndUpdate(id, data, {
      new: true,
      runValidators: true,
    });
    if (!user) throw new NotFoundException('User not found');
    return user;
  }

  async updatePasswordAndInvalidateTokens(id: string, password: string) {
    const user = await this.users.findByIdAndUpdate(
      id,
      { password, $inc: { tokenVersion: 1 } },
      { new: true },
    );
    if (!user) throw new NotFoundException('User not found');
  }

  async invalidateTokens(id: string) {
    const result = await this.users.updateOne(
      { _id: id },
      { $inc: { tokenVersion: 1 } },
    );
    if (!result.matchedCount) throw new NotFoundException('User not found');
  }
}
